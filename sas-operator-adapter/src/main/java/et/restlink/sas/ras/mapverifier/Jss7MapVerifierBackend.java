/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.LocationInformation;
import org.restcomm.protocols.ss7.map.api.primitives.CellGlobalIdOrServiceAreaIdOrLAI;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.model.LocationEvidence;
import et.restlink.sas.fsm.SasTimeouts;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.ras.authvector.AuthVector;
import et.restlink.sas.ras.authvector.AuthVectorBackend;
import et.restlink.sas.ras.authvector.AuthVectorException;
import et.restlink.sas.ras.authvector.AuthVectorFailure;
import et.restlink.sas.model.VerificationEvidence;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.restcomm.protocols.ss7.config.Ss7Stack;
import org.restcomm.protocols.ss7.config.Ss7StackBuilder;
import org.restcomm.protocols.ss7.indicator.NatureOfAddress;
import org.restcomm.protocols.ss7.indicator.NumberingPlan;
import org.restcomm.protocols.ss7.indicator.RoutingIndicator;
import org.restcomm.protocols.ss7.map.api.MAPApplicationContext;
import org.restcomm.protocols.ss7.map.api.MAPApplicationContextName;
import org.restcomm.protocols.ss7.map.api.MAPApplicationContextVersion;
import org.restcomm.protocols.ss7.map.api.MAPDialog;
import org.restcomm.protocols.ss7.map.api.MAPDialogListener;
import org.restcomm.protocols.ss7.map.api.MAPException;
import org.restcomm.protocols.ss7.map.api.MAPMessage;
import org.restcomm.protocols.ss7.map.api.MAPParameterFactory;
import org.restcomm.protocols.ss7.map.api.MAPProvider;
import org.restcomm.protocols.ss7.map.api.errors.MAPErrorMessage;
import org.restcomm.protocols.ss7.map.api.dialog.MAPAbortProviderReason;
import org.restcomm.protocols.ss7.map.api.dialog.MAPAbortSource;
import org.restcomm.protocols.ss7.map.api.dialog.MAPNoticeProblemDiagnostic;
import org.restcomm.protocols.ss7.map.api.dialog.MAPRefuseReason;
import org.restcomm.protocols.ss7.map.api.dialog.MAPUserAbortChoice;
import org.restcomm.protocols.ss7.map.api.primitives.AddressNature;
import org.restcomm.protocols.ss7.map.api.primitives.AddressString;
import org.restcomm.protocols.ss7.map.api.primitives.IMEI;
import org.restcomm.protocols.ss7.map.api.primitives.IMSI;
import org.restcomm.protocols.ss7.map.api.primitives.ISDNAddressString;
import org.restcomm.protocols.ss7.map.api.primitives.MAPExtensionContainer;
import org.restcomm.protocols.ss7.map.api.primitives.SubscriberIdentity;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPDialogMobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPServiceMobilityListener;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationFailureReportRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationFailureReportResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.SendAuthenticationInfoRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.SendAuthenticationInfoResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.SendIdentificationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.SendIdentificationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.ForwardCheckSSIndicationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.ResetRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.RestoreDataRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.RestoreDataResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.imei.CheckImeiRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.imei.CheckImeiResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.CancelLocationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.CancelLocationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.PurgeMSRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.PurgeMSResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateGprsLocationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateGprsLocationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateLocationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateLocationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.oam.ActivateTraceModeRequest_Mobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.oam.ActivateTraceModeResponse_Mobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeInterrogationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeInterrogationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeModificationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeModificationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeSubscriptionInterrogationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeSubscriptionInterrogationResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.CallForwardingData;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.DomainType;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.ProvideSubscriberInfoRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.ProvideSubscriberInfoResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.RequestedInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.RequestedSubscriptionInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberState;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberStateChoice;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.DeleteSubscriberDataRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.DeleteSubscriberDataResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.ExtForwFeature;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.InsertSubscriberDataRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.InsertSubscriberDataResponse;
import org.restcomm.protocols.ss7.map.api.service.supplementary.SSForBSCode;
import org.restcomm.protocols.ss7.sccp.impl.parameter.BCDEvenEncodingScheme;
import org.restcomm.protocols.ss7.sccp.impl.parameter.ParameterFactoryImpl;
import org.restcomm.protocols.ss7.sccp.parameter.GlobalTitle;
import org.restcomm.protocols.ss7.sccp.parameter.SccpAddress;
import org.restcomm.protocols.ss7.tcap.asn.comp.Problem;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Real MAP backend over a jSS7 (coral-valley) stack: the entitlement server acting as an
 * operator-internal gsmSCF towards the operator's OWN HLR.
 *
 * <p>Cloned from the {@code map/load} USSD harness pattern: build the stack with
 * {@link Ss7StackBuilder}, register a {@link MAPServiceMobilityListener} +
 * {@link MAPDialogListener}, then drive one TCAP dialog per stage.</p>
 *
 * <p><strong>Operations and the node each one asks (3GPP TS 29.002):</strong></p>
 * <ul>
 *   <li><b>Verify / monitoring / device change</b> — MAP-ANY-TIME-INTERROGATION
 *       (operation code 71, {@code anyTimeInfoEnquiryContext-v3}, clauses 8.11.1 and
 *       17.3.2.29) to the HLR global title on SSN 6, requesting location information,
 *       subscriber state and the IMEI, with the configured gsmSCF-Address. The HLR may
 *       screen on that address (clause 8.11.1.3): the operator allow-lists it.</li>
 *   <li><b>Call forwarding</b> — MAP-ANY-TIME-SUBSCRIPTION-INTERROGATION (operation code
 *       62, {@code anyTimeInfoHandlingContext-v3}, clauses 8.11.3 and 17.3.2.47), one dialog
 *       per forwarding SS-Code.</li>
 *   <li><b>Entitlement auth vectors</b> — SAI only ({@link AuthVectorBackend}), never ATI.</li>
 *   <li><b>Not used:</b> PROVIDE-SUBSCRIBER-INFO asks the VLR/SGSN/MME and is sent by the
 *       HLR (clause 8.11.2.1) — a conformant HLR does not answer it; SAI on the verify path
 *       consumed real vectors and showed no SIM change.</li>
 * </ul>
 *
 * <p><strong>Invariants:</strong> own HLR only (never interconnect, FS.11 Category 1);
 * an inbound ATI is never answered; fail closed on any timeout, reject, abort or error;
 * one dialog per stage, aborted when its budget expires (no dialog leak).</p>
 */
public final class Jss7MapVerifierBackend
        implements MapVerifierBackend, AuthVectorBackend,
        MAPServiceMobilityListener, MAPDialogListener {

    private static final Logger LOG = LogManager.getLogger(Jss7MapVerifierBackend.class);

    private static final RoutingIndicator ROUTING = RoutingIndicator.ROUTING_BASED_ON_GLOBAL_TITLE;
    private static final int HLR_SSN = 6;

    /** Configuration key of the gsmSCF-Address the HLR screens ATI/ATSI on. */
    public static final String GSMSCF_ADDRESS_KEY = "sas.transport.map.gsmscf-address";

    private final Path configPath;
    private final String hlrGt;
    private final String localGt;
    /** E.164 digits of the gsmSCF-Address, or null when not (validly) configured. */
    private final String gsmScfDigits;

    private volatile Ss7Stack stack;
    private volatile MAPProvider mapProvider;
    private volatile boolean started;
    private volatile IdentityObserver imeiObserver;

    /** One any-time interrogation in flight. */
    private record AtiCall(String msisdnE164, CompletableFuture<AtiResult> future) {
    }

    /** The answer for one forwarding service: reported active state, or an error. */
    private record TypeAnswer(MapOutcome outcome, Boolean active, MapUserError error) {
    }

    /** One any-time subscription interrogation in flight (one forwarding service). */
    private record AtsiCall(ForwardingType type, CompletableFuture<TypeAnswer> future) {
    }

    private final Map<Long, AtiCall> atiPending = new ConcurrentHashMap<>();
    private final Map<Long, AtsiCall> atsiPending = new ConcurrentHashMap<>();

    /** Entitlement-path SAI exchanges (Phase 1b/1c). */
    private final Map<Long, CompletableFuture<AuthVector>> vectorPending =
            new ConcurrentHashMap<>();

    /** A stack without a gsmSCF-Address: the vector path works, ATI/ATSI fail closed. */
    public Jss7MapVerifierBackend(Path configPath, String hlrGt, String localGt) {
        this(configPath, hlrGt, localGt, null);
    }

    /**
     * @param gsmScfAddress E.164 address this node uses as gsmSCF-Address in ATI/ATSI
     *                      ({@value #GSMSCF_ADDRESS_KEY}); without a valid one no ATI or
     *                      ATSI is ever sent and every such request fails closed
     */
    public Jss7MapVerifierBackend(Path configPath, String hlrGt, String localGt, String gsmScfAddress) {
        this.configPath = configPath;
        this.hlrGt = hlrGt;
        this.localGt = localGt;
        this.gsmScfDigits = gsmScfAddress == null ? null
                : PhoneNumberNormalizer.toDigits(gsmScfAddress.trim()).orElse(null);
    }

    public synchronized void start() {
        if (started) {
            return;
        }
        try {
            stack = Ss7StackBuilder.build(configPath);
            mapProvider = stack.mapProvider();
            if (mapProvider == null) {
                throw new IllegalStateException("jSS7 stack has no MAP provider");
            }
            mapProvider.getMAPServiceMobility().addMAPServiceListener(this);
            mapProvider.addMAPDialogListener(this);
            // This jSS7 fork gates dialog creation on an explicitly activated
            // service: MAPStackImpl.start() brings up TCAP and the provider but never
            // calls MAPServiceBase.activate(), so without this every createNewDialog
            // throws "MAPServiceMobility is not activated".
            mapProvider.getMAPServiceMobility().activate();
            started = true;
            LOG.info("[map-verifier] jSS7 stack started — HLR GT={} gsmSCF={} (ATI/ATSI to the own "
                    + "HLR; SAI for auth vectors only)", hlrGt, gsmScfDigits == null ? "NOT SET" : "set");
            if (gsmScfDigits == null) {
                LOG.error("[map-verifier] {} is not set to an E.164 address: no ATI or ATSI will be "
                        + "sent and every verify / device / forwarding question fails closed", GSMSCF_ADDRESS_KEY);
            }
        } catch (Exception e) {
            LOG.error("[map-verifier] jSS7 stack failed to start — verifier will fail-closed", e);
            started = false;
        }
    }

    public synchronized void stop() {
        started = false;
        atiPending.values().forEach(c -> c.future().complete(AtiResult.failed()));
        atiPending.clear();
        atsiPending.values().forEach(c -> c.future().complete(new TypeAnswer(MapOutcome.FAILED, null, null)));
        atsiPending.clear();
        vectorPending.values().forEach(f -> f.completeExceptionally(
                new AuthVectorException(AuthVectorFailure.UNREACHABLE, "MAP stack stopped")));
        vectorPending.clear();
        if (mapProvider != null) {
            mapProvider.getMAPServiceMobility().deactivate();
            mapProvider = null;
        }
        if (stack != null) {
            stack.stop();
            stack = null;
        }
        LOG.info("[map-verifier] jSS7 stack stopped");
    }

    public boolean isStarted() {
        return started;
    }

    /** True when a valid gsmSCF-Address is configured (ATI/ATSI can be sent). */
    public boolean gsmScfConfigured() {
        return gsmScfDigits != null;
    }

    /**
     * Receives the TAC+SNR of every IMEI an ATI answer carries, for the device history of
     * the entitlement server. The SVN is never passed on (see {@link ImeiDigits}).
     */
    public void setImeiObserver(IdentityObserver observer) {
        this.imeiObserver = observer;
    }

    /**
     * The live MAP provider, so other transports in this process can share
     * <b>one</b> jSS7 stack instead of dialling the same HLR twice.
     *
     * <p>Not a convenience: two stacks on one host collide on the SCTP local port,
     * and the second association never comes up, which shows up much later as
     * "No AS found for routing message" on exactly one operation. The entitlement
     * service therefore rides this stack — the same reasoning that made the SWx
     * auth-vector source share the corsac link.</p>
     *
     * @return the provider, or {@code null} before {@link #start()}
     */
    public MAPProvider mapProvider() {
        return mapProvider;
    }

    // ---- verify path: one ATI to the own HLR ------------------------------------

    /**
     * Verify-path evidence from ONE any-time interrogation (no SAI, no PSI). The ATI asks by
     * MSISDN; the IMSI is only used when no number is given. ATI carries no SIM-change
     * signal, so {@code notSimSwapped} is false here and the SIM-change source decides.
     */
    @Override
    public CompletableFuture<VerificationEvidence> verify(String msisdn, String imsi,
                                                          AccessTech accessTech, long nowMs) {
        return ati(msisdn, imsi).thenApply(AtiResult::toEvidence);
    }

    @Override
    public CompletableFuture<AtiResult> interrogate(String msisdn) {
        return ati(msisdn, null);
    }

    private CompletableFuture<AtiResult> ati(String msisdn, String imsi) {
        if (!started || mapProvider == null) {
            return CompletableFuture.completedFuture(AtiResult.failed());
        }
        if (gsmScfDigits == null) {
            LOG.warn("[map-verifier] ATI not sent: {} is not configured (fail closed)", GSMSCF_ADDRESS_KEY);
            return CompletableFuture.completedFuture(AtiResult.failed());
        }
        String digits = msisdn == null ? null : PhoneNumberNormalizer.toDigits(msisdn).orElse(null);
        if (digits == null && (imsi == null || imsi.isBlank())) {
            return CompletableFuture.completedFuture(AtiResult.failed());
        }
        CompletableFuture<AtiResult> out = new CompletableFuture<>();
        CompletableFuture<AtiResult> done;
        MAPDialogMobility dialog = null;
        try {
            MAPParameterFactory pf = mapProvider.getMAPParameterFactory();
            // TS 29.002 clause 17.7.8: SubscriberIdentity ::= CHOICE { imsi [0], msisdn [1] }.
            SubscriberIdentity who = digits != null
                    ? pf.createSubscriberIdentity(isdn(pf, digits))
                    : pf.createSubscriberIdentity(pf.createIMSI(imsi));
            // TS 29.002 clause 17.7.1 RequestedInfo: locationInformation [0], subscriberState [1],
            // imei [6]. The imei field sits after the extension marker and needs the v3
            // application context (anyTimeInfoEnquiryContext-v3, clause 17.3.2.29). No
            // currentLocation: the HLR is not asked to page the handset. The CS domain is
            // named explicitly because SubscriberState is the CS state.
            RequestedInfo requestedInfo = pf.createRequestedInfo(
                    true,               // locationInformation
                    true,               // subscriberState
                    null,               // extensionContainer
                    false,              // currentLocation
                    DomainType.csDomain,
                    true,               // imei
                    false,              // msClassmark
                    false,              // mnpRequestedInfo
                    false);             // locationInformationEPSSupported
            dialog = openDialog(MAPApplicationContextName.anyTimeEnquiryContext);
            long dialogId = dialog.getLocalDialogId();
            AtiCall call = new AtiCall(digits == null ? null : "+" + digits, out);
            atiPending.put(dialogId, call);
            MAPDialogMobility sent = dialog;
            // A budget expiry is the one ending no listener sees: clear the entry and abort.
            // The caller gets the stage that completes after this clean-up, so nothing is
            // left open when it reads the answer.
            done = out.whenComplete((r, e) -> {
                if (atiPending.remove(dialogId, call) && r != null && r.outcome() == MapOutcome.TIMEOUT) {
                    abortDialog(sent);
                }
            });
            // TS 29.002 clause 17.7.1: AnyTimeInterrogationArg carries gsmSCF-Address [3].
            dialog.addAnyTimeInterrogationRequest(who, requestedInfo, isdn(pf, gsmScfDigits), null);
            dialog.send();
            LOG.debug("[map-verifier] ATI sent dialog={} msisdn={}", dialogId, mask(digits));
        } catch (Exception e) {
            if (dialog != null) {
                atiPending.remove(dialog.getLocalDialogId());
            }
            LOG.warn("[map-verifier] ATI could not be sent — fail closed: {}", e.toString());
            out.complete(AtiResult.failed());
            return out;
        }
        out.completeOnTimeout(AtiResult.timeout(), SasTimeouts.MAP_MS, TimeUnit.MILLISECONDS);
        return done;
    }

    // ---- call forwarding: ATSI, one dialog per forwarding service ----------------

    /**
     * The forwarding state of {@code msisdn}: one any-time subscription interrogation per
     * {@link ForwardingType} (requestedSS-Info = that SS-Code, TS 29.002 clause 17.7.1
     * RequestedSubscriptionInfo), all sent at once and bounded together by the MAP budget.
     * A service whose answer carries no CallForwardingData, or that the HLR answers with
     * ss-NotAvailable / informationNotAvailable, is not reported. Any other error refuses
     * the whole answer; a timeout aborts every dialog still open.
     */
    @Override
    public CompletableFuture<ForwardingResult> forwarding(String msisdn) {
        if (!started || mapProvider == null) {
            return CompletableFuture.completedFuture(ForwardingResult.failed());
        }
        if (gsmScfDigits == null) {
            LOG.warn("[map-verifier] ATSI not sent: {} is not configured (fail closed)", GSMSCF_ADDRESS_KEY);
            return CompletableFuture.completedFuture(ForwardingResult.failed());
        }
        String digits = msisdn == null ? null : PhoneNumberNormalizer.toDigits(msisdn).orElse(null);
        if (digits == null) {
            return CompletableFuture.completedFuture(ForwardingResult.failed());
        }
        Map<ForwardingType, CompletableFuture<TypeAnswer>> asked = new EnumMap<>(ForwardingType.class);
        List<MAPDialogMobility> dialogs = new ArrayList<>();
        for (ForwardingType type : ForwardingType.values()) {
            CompletableFuture<TypeAnswer> one = new CompletableFuture<>();
            asked.put(type, one);
            MAPDialogMobility dialog = null;
            try {
                MAPParameterFactory pf = mapProvider.getMAPParameterFactory();
                SSForBSCode ss = pf.createSSForBSCode(pf.createSSCode(type.ssCode()), null, false);
                RequestedSubscriptionInfo info = pf.createRequestedSubscriptionInfo(ss, false, null,
                        false, false, null, null, false, false, false, false, false, false, false);
                dialog = openDialog(MAPApplicationContextName.anyTimeInfoHandlingContext);
                atsiPending.put(dialog.getLocalDialogId(), new AtsiCall(type, one));
                // TS 29.002 clause 17.7.1: AnyTimeSubscriptionInterrogationArg carries
                // gsmSCF-Address [2].
                dialog.addAnyTimeSubscriptionInterrogationRequest(
                        pf.createSubscriberIdentity(isdn(pf, digits)), info, isdn(pf, gsmScfDigits), null, false);
                dialog.send();
                dialogs.add(dialog);
            } catch (Exception e) {
                if (dialog != null) {
                    atsiPending.remove(dialog.getLocalDialogId());
                }
                LOG.warn("[map-verifier] ATSI {} could not be sent — fail closed: {}", type, e.toString());
                one.complete(new TypeAnswer(MapOutcome.FAILED, null, null));
            }
        }
        CompletableFuture<ForwardingResult> out = new CompletableFuture<>();
        CompletableFuture.allOf(asked.values().toArray(CompletableFuture[]::new))
                .thenRun(() -> out.complete(combine(asked)));
        out.completeOnTimeout(ForwardingResult.timeout(), SasTimeouts.MAP_MS, TimeUnit.MILLISECONDS);
        return out.whenComplete((r, e) -> {
            // Whatever the ending, no entry and no open dialog outlives the answer.
            for (MAPDialogMobility d : dialogs) {
                AtsiCall left = atsiPending.remove(d.getLocalDialogId());
                if (left != null) {
                    left.future().complete(new TypeAnswer(MapOutcome.TIMEOUT, null, null));
                    abortDialog(d);
                }
            }
        });
    }

    private static ForwardingResult combine(Map<ForwardingType, CompletableFuture<TypeAnswer>> asked) {
        Map<ForwardingType, Boolean> reported = new EnumMap<>(ForwardingType.class);
        for (Map.Entry<ForwardingType, CompletableFuture<TypeAnswer>> e : asked.entrySet()) {
            TypeAnswer a = e.getValue().getNow(new TypeAnswer(MapOutcome.FAILED, null, null));
            switch (a.outcome()) {
                case REFUSED -> {
                    return ForwardingResult.refused(a.error());
                }
                case TIMEOUT -> {
                    return ForwardingResult.timeout();
                }
                case FAILED -> {
                    return ForwardingResult.failed();
                }
                case ANSWERED -> {
                    if (a.active() != null) {
                        reported.put(e.getKey(), a.active());
                    }
                }
            }
        }
        return ForwardingResult.answered(reported);
    }

    /**
     * One forwarding service: active when any of its features has the A bit of its
     * Ext-SS-Status set (TS 29.002 clause 17.7.1, Ext-SS-Status octet 1 bit 1); reported
     * but inactive otherwise; not reported without CallForwardingData or features.
     */
    static Boolean forwardingActive(CallForwardingData data) {
        if (data == null || data.getForwardingFeatureList() == null || data.getForwardingFeatureList().isEmpty()) {
            return null;
        }
        for (ExtForwFeature f : data.getForwardingFeatureList()) {
            if (f != null && f.getSsStatus() != null && f.getSsStatus().getBitA()) {
                return Boolean.TRUE;
            }
        }
        return Boolean.FALSE;
    }

    // ---- AuthVectorBackend (the TS.43 entitlement path, same stack) ------------
    //
    // The entitlement service needs the vector, not a boolean. It reuses this stack,
    // this listener and this TCAP dialog machinery rather than opening a second
    // association to the same HLR.

    // 3GPP TS 29.002 clause 17.7.1 (MAP-MS-DataTypes): RAND, CK, IK and AUTN are
    // OCTET STRING (SIZE (16)), XRES is SIZE (4..16), AUTS is SIZE (14).
    private static final int RAND_LEN = 16;
    private static final int KEY_LEN = 16;
    private static final int AUTN_LEN = 16;
    private static final int AUTS_LEN = 14;
    private static final int XRES_MIN_LEN = 4;
    private static final int XRES_MAX_LEN = 16;

    @Override
    public CompletableFuture<AuthVector> fetch(String imsi, String scheme) {
        return requestVector(imsi, scheme, null, null);
    }

    @Override
    public CompletableFuture<AuthVector> resync(String imsi, String scheme,
                                                byte[] rand, byte[] auts) {
        // TS 29.002 clause 17.7.1: Re-synchronisationInfo ::= SEQUENCE { rand RAND, auts AUTS }.
        // The RAND is the one of the challenge the card refused (TS 33.102 clause 6.3.5).
        // Anything else is refused here: the HLR is not asked, the sequence number not moved.
        if (rand == null || rand.length != RAND_LEN) {
            return CompletableFuture.failedFuture(new IllegalArgumentException(
                    "re-synchronisation needs the 16-octet RAND of the refused challenge"));
        }
        if (auts == null || auts.length != AUTS_LEN) {
            return CompletableFuture.failedFuture(new IllegalArgumentException(
                    "AUTS must be 14 octets"));
        }
        return requestVector(imsi, scheme, rand.clone(), auts.clone());
    }

    @Override
    public String name() {
        return "map-sai";
    }

    private CompletableFuture<AuthVector> requestVector(String imsi, String scheme,
                                                        byte[] resyncRand, byte[] auts) {
        if (!started || mapProvider == null) {
            return CompletableFuture.failedFuture(new AuthVectorException(
                    AuthVectorFailure.UNREACHABLE, "MAP transport is not started"));
        }
        if (imsi == null || imsi.isBlank()) {
            return CompletableFuture.failedFuture(new IllegalArgumentException("IMSI is required"));
        }
        if (!AuthVector.EAP_AKA.equals(scheme) && !AuthVector.EAP_AKA_PRIME.equals(scheme)) {
            return CompletableFuture.failedFuture(
                    new IllegalArgumentException("unsupported AKA scheme: " + scheme));
        }
        CompletableFuture<AuthVector> out = new CompletableFuture<>();
        MAPDialogMobility dialog = null;
        try {
            dialog = openDialog(MAPApplicationContextName.infoRetrievalContext);
            Long dialogId = dialog.getLocalDialogId();
            vectorPending.put(dialogId, out);
            MAPDialogMobility sent = dialog;
            // Every ending (answer, returnError, abort, budget) clears the entry; only a
            // budget expiry still owns a live dialog, so only that path aborts it.
            out.whenComplete((vector, error) -> {
                vectorPending.remove(dialogId, out);
                if (error instanceof TimeoutException) {
                    abortDialog(sent);
                }
            });
            IMSI imsiParam = mapProvider.getMAPParameterFactory().createIMSI(imsi);
            if (auts != null) {
                // TS 29.002 clause 17.7.1: the re-synchronisation info is RAND and AUTS.
                var resync = mapProvider.getMAPParameterFactory()
                        .createReSynchronisationInfo(resyncRand, auts);
                dialog.addSendAuthenticationInfoRequest(imsiParam, 1, false, true, resync,
                        null, null, null, null, false, false);
            } else {
                dialog.addSendAuthenticationInfoRequest(imsiParam, 1, false, true, null,
                        null, null, null, null, false, false);
            }
            dialog.send();
            LOG.info("[auth-vector] SAI sent imsi={} scheme={} resync={}",
                    maskIdentity(imsi), scheme, auts != null);
        } catch (Exception e) {
            if (dialog != null) {
                vectorPending.remove(dialog.getLocalDialogId());
            }
            LOG.warn("[auth-vector] SAI send failed imsi={}", maskIdentity(imsi), e);
            // Nothing reached the HLR (no dialog, no association): no answer was had.
            out.completeExceptionally(new AuthVectorException(AuthVectorFailure.UNREACHABLE,
                    "SAI could not be sent", e));
            return out;
        }
        out.orTimeout(SasTimeouts.MAP_MS, TimeUnit.MILLISECONDS)
                .whenComplete((vector, error) -> {
                    if (error != null) {
                        LOG.warn("[auth-vector] SAI did not complete — no vector: {}", error.toString());
                    }
                });
        return out;
    }

    /**
     * The first quintuplet of the answer, exactly as the HLR sent it (TS 29.002 clause
     * 17.7.1: {@code AuthenticationQuintuplet ::= SEQUENCE { rand, xres, ck, ik, autn }}).
     * Quintuplet-only and fail-closed: a triplet list, an empty list or an element of
     * another size than the ASN.1 allows is a refusal. AUTN is never derived here — the
     * card verifies the one the AuC computed (TS 33.102 clause 6.3.3).
     *
     * <p>Typed cause: no quintuplet (triplets only, or no set) is the HLR's
     * {@link AuthVectorFailure#REFUSED}; an element of a size the ASN.1 of clause 17.7.1
     * does not allow is a malformed answer, {@link AuthVectorFailure#INVALID}.</p>
     */
    private AuthVector toAuthVector(SendAuthenticationInfoResponse resp) {
        var sets = resp.getAuthenticationSetList();
        var quintuplets = sets == null ? null : sets.getQuintupletList();
        var list = quintuplets == null ? null : quintuplets.getAuthenticationQuintuplets();
        if (list == null || list.isEmpty()) {
            if (sets != null && sets.getTripletList() != null) {
                throw new AuthVectorException(AuthVectorFailure.REFUSED,
                        "HLR returned GSM triplets; EAP-AKA needs a UMTS quintuplet");
            }
            throw new AuthVectorException(AuthVectorFailure.REFUSED,
                    "SAI carried no authentication set (fail-closed)");
        }
        var q = list.get(0);
        byte[] rand = q.getRand();
        byte[] res = q.getXres();
        byte[] ck = q.getCk();
        byte[] ik = q.getIk();
        byte[] autn = q.getAutn();
        if (!hasLength(rand, RAND_LEN) || !hasLength(ck, KEY_LEN) || !hasLength(ik, KEY_LEN)
                || res == null || res.length < XRES_MIN_LEN || res.length > XRES_MAX_LEN) {
            throw new AuthVectorException(AuthVectorFailure.INVALID, "SAI quintuplet is malformed");
        }
        if (!hasLength(autn, AUTN_LEN)) {
            throw new AuthVectorException(AuthVectorFailure.INVALID,
                    "SAI quintuplet carries no 16-octet AUTN (fail-closed)");
        }
        return new AuthVector(rand, autn, res, ck, ik, AuthVector.EAP_AKA);
    }

    private static boolean hasLength(byte[] value, int length) {
        return value != null && value.length == length;
    }

    private static String maskIdentity(String imsi) {
        if (imsi == null || imsi.length() < 6) {
            return "***";
        }
        return imsi.substring(0, 3) + "****" + imsi.substring(imsi.length() - 2);
    }

    /** A number for a log line: country code and the last two digits only. */
    private static String mask(String digits) {
        if (digits == null || digits.length() < 6) {
            return "***";
        }
        return digits.substring(0, 3) + "****" + digits.substring(digits.length() - 2);
    }

    private static ISDNAddressString isdn(MAPParameterFactory pf, String digits) {
        return pf.createISDNAddressString(AddressNature.international_number,
                org.restcomm.protocols.ss7.map.api.primitives.NumberingPlan.ISDN, digits);
    }

    private MAPDialogMobility openDialog(MAPApplicationContextName ctxName) throws MAPException {
        MAPApplicationContext ctx = MAPApplicationContext.getInstance(ctxName,
                MAPApplicationContextVersion.version3);
        if (ctx == null) {
            throw new MAPException("no version 3 application context for " + ctxName);
        }
        SccpAddress localAddr = gtAddress(localGt);
        SccpAddress hlrAddr = gtAddress(hlrGt);
        return mapProvider.getMAPServiceMobility()
                .createNewDialog(ctx, localAddr, null, hlrAddr, null);
    }

    private SccpAddress gtAddress(String digits) {
        return gtAddress(digits, HLR_SSN);
    }

    /**
     * @param ssn service selector for the endpoint — 6 (HLR) for ATI/ATSI/SAI, 3 (OAM)
     *            for sendImsi. Sending on the wrong SSN is a routing failure, not a
     *            cosmetic mismatch.
     */
    public static SccpAddress gtAddress(String digits, int ssn) {
        ParameterFactoryImpl pf = new ParameterFactoryImpl();
        GlobalTitle gt = pf.createGlobalTitle(digits, 0, NumberingPlan.ISDN_TELEPHONY,
                BCDEvenEncodingScheme.INSTANCE, NatureOfAddress.INTERNATIONAL);
        return pf.createSccpAddress(ROUTING, gt, 0, ssn);
    }

    private void abortDialog(MAPDialog dialog) {
        try {
            dialog.abort(null);
        } catch (Exception e) {
            LOG.debug("[map-verifier] abort failed: {}", e.toString());
        }
    }

    // ---- MAPServiceMobilityListener — the answers we asked for -------------------

    @Override
    public void onAnyTimeInterrogationResponse(AnyTimeInterrogationResponse resp) {
        MAPDialog dialog = resp.getMAPDialog();
        AtiCall call = atiPending.remove(dialog.getLocalDialogId());
        if (call == null) {
            return;
        }
        AtiResult result;
        try {
            result = toAtiResult(call.msisdnE164(), resp.getSubscriberInfo());
        } catch (RuntimeException e) {
            LOG.warn("[map-verifier] ATI answer could not be read — fail closed: {}", e.toString());
            result = AtiResult.failed();
        }
        call.future().complete(result);
    }

    /**
     * Reads one ATI answer: subscriberState assumedIdle or camelBusy is reachable;
     * netDetNotReachable and notProvidedFromVLR are not (TS 29.002 clause 17.7.1,
     * SubscriberState). An IMEI goes to the observer before the caller is completed, so
     * the history holds it when the caller reads it.
     */
    private AtiResult toAtiResult(String msisdnE164, SubscriberInfo info) {
        if (info == null) {
            return AtiResult.answered(false, false, null, false);
        }
        boolean reachable = false;
        SubscriberState state = info.getSubscriberState();
        if (state != null && state.getSubscriberStateChoice() != null) {
            SubscriberStateChoice choice = state.getSubscriberStateChoice();
            reachable = choice == SubscriberStateChoice.assumedIdle
                    || choice == SubscriberStateChoice.camelBusy;
        }
        boolean imeiReported = false;
        IMEI imei = info.getIMEI();
        if (imei != null) {
            String tacSnr = ImeiDigits.tacSnr(imei.getIMEI()).orElse(null);
            if (tacSnr != null) {
                imeiReported = true;
                IdentityObserver observer = imeiObserver;
                if (observer != null && msisdnE164 != null) {
                    try {
                        observer.observed(msisdnE164, tacSnr);
                    } catch (RuntimeException e) {
                        LOG.warn("[map-verifier] IMEI history not updated: {}", e.toString());
                    }
                }
            } else {
                LOG.warn("[map-verifier] ATI answer carries an IMEI that is not 14-16 digits — ignored");
            }
        }
        LocationInformation where = info.getLocationInformation();
        return AtiResult.answered(reachable, where != null, locationEvidence(where), imeiReported,
                cellIdentity(where));
    }

    @Override
    public void onAnyTimeSubscriptionInterrogationResponse(AnyTimeSubscriptionInterrogationResponse resp) {
        MAPDialog dialog = resp.getMAPDialog();
        AtsiCall call = atsiPending.remove(dialog.getLocalDialogId());
        if (call == null) {
            return;
        }
        TypeAnswer answer;
        try {
            answer = new TypeAnswer(MapOutcome.ANSWERED, forwardingActive(resp.getCallForwardingData()), null);
        } catch (RuntimeException e) {
            answer = new TypeAnswer(MapOutcome.FAILED, null, null);
        }
        call.future().complete(answer);
    }

    /**
     * Location evidence metadata from an ATI answer (layered ADR R8): the age of the last
     * location update and the serving PLMN from the CGI/SAI or LAI. The cell identity and
     * LAC are read past, never kept. MNC is formatted with two digits when below 100, so
     * a three-digit MNC under 100 reads as two digits (jSS7 exposes it as an int).
     */
    static LocationEvidence locationEvidence(LocationInformation where) {
        if (where == null) {
            return null;
        }
        Integer age = where.getAgeOfLocationInformation();
        String mcc = null;
        String mnc = null;
        CellGlobalIdOrServiceAreaIdOrLAI cell = where.getCellGlobalIdOrServiceAreaIdOrLAI();
        try {
            if (cell != null && cell.getCellGlobalIdOrServiceAreaIdFixedLength() != null) {
                mcc = String.format("%03d", cell.getCellGlobalIdOrServiceAreaIdFixedLength().getMCC());
                mnc = String.format("%02d", cell.getCellGlobalIdOrServiceAreaIdFixedLength().getMNC());
            } else if (cell != null && cell.getLAIFixedLength() != null) {
                mcc = String.format("%03d", cell.getLAIFixedLength().getMCC());
                mnc = String.format("%02d", cell.getLAIFixedLength().getMNC());
            }
        } catch (MAPException | RuntimeException e) {
            mcc = null;
            mnc = null;
        }
        if (age == null && mcc == null) {
            return null;
        }
        try {
            return new LocationEvidence(age, mcc, mnc);
        } catch (IllegalArgumentException e) {
            return age == null ? null : new LocationEvidence(age, null, null);
        }
    }

    /**
     * The CGI of an ATI answer (MCC, MNC, LAC, cell id) for the cell-site lookup inside sas-ecs;
     * null for an LAI-only or SAI answer, or an unreadable one. Never logged.
     */
    static et.restlink.sas.model.CellIdentity cellIdentity(LocationInformation where) {
        if (where == null || where.getCellGlobalIdOrServiceAreaIdOrLAI() == null) {
            return null;
        }
        try {
            var cgi = where.getCellGlobalIdOrServiceAreaIdOrLAI().getCellGlobalIdOrServiceAreaIdFixedLength();
            if (cgi == null) {
                return null;
            }
            return new et.restlink.sas.model.CellIdentity(String.format("%03d", cgi.getMCC()),
                    String.format("%02d", cgi.getMNC()), cgi.getLac(), cgi.getCellIdOrServiceAreaCode());
        } catch (MAPException | RuntimeException e) {
            return null;
        }
    }

    @Override
    public void onSendAuthenticationInfoResponse(SendAuthenticationInfoResponse resp) {
        MAPDialog dialog = resp.getMAPDialog();
        CompletableFuture<AuthVector> vectorFuture = vectorPending.remove(dialog.getLocalDialogId());
        if (vectorFuture == null) {
            return;
        }
        try {
            dialog.release();
            // Entitlement path: hand the vector over, or refuse. A GSM triplet set
            // cannot ground EAP-AKA, so it is a refusal and never a downgrade.
            try {
                vectorFuture.complete(toAuthVector(resp));
            } catch (RuntimeException e) {
                vectorFuture.completeExceptionally(e);
            }
        } catch (Exception e) {
            vectorFuture.completeExceptionally(e instanceof AuthVectorException ? e
                    : new AuthVectorException(AuthVectorFailure.UNREACHABLE,
                            "SAI answer could not be taken", e));
        }
    }

    // ---- MAPDialogListener — fail-closed on any abnormal end -------------

    @Override
    public void onDialogTimeout(MAPDialog dialog) {
        failPending(dialog, MapOutcome.TIMEOUT, AuthVectorFailure.UNREACHABLE);
        try {
            dialog.abort(null);
        } catch (Exception ignore) {
            // already ending
        }
    }

    @Override
    public void onDialogReject(MAPDialog dialog, MAPRefuseReason reason,
                               org.restcomm.protocols.ss7.tcap.asn.ApplicationContextName acn,
                               MAPExtensionContainer ext) {
        failPending(dialog, MapOutcome.FAILED, AuthVectorFailure.UNREACHABLE);
    }

    @Override
    public void onDialogUserAbort(MAPDialog dialog, MAPUserAbortChoice choice,
                                  MAPExtensionContainer ext) {
        failPending(dialog, MapOutcome.FAILED, AuthVectorFailure.UNREACHABLE);
    }

    @Override
    public void onDialogProviderAbort(MAPDialog dialog, MAPAbortProviderReason reason,
                                      MAPAbortSource source, MAPExtensionContainer ext) {
        failPending(dialog, MapOutcome.FAILED, AuthVectorFailure.UNREACHABLE);
    }

    /**
     * @param vectorFailure the typed cause for a pending vector request: a dialog that
     *                      was rejected, aborted or timed out gave no answer
     *                      ({@link AuthVectorFailure#UNREACHABLE}); an error component is
     *                      the HLR's answer ({@link AuthVectorFailure#REFUSED})
     */
    private void failPending(MAPDialog dialog, MapOutcome how, AuthVectorFailure vectorFailure) {
        Long dialogId = dialog.getLocalDialogId();
        AtiCall ati = atiPending.remove(dialogId);
        if (ati != null) {
            ati.future().complete(how == MapOutcome.TIMEOUT ? AtiResult.timeout() : AtiResult.failed());
        }
        AtsiCall atsi = atsiPending.remove(dialogId);
        if (atsi != null) {
            atsi.future().complete(new TypeAnswer(how, null, null));
        }
        // Entitlement path: a returnError / reject / abort is a final "no vector" now,
        // not after the 2 s budget.
        CompletableFuture<AuthVector> vector = vectorPending.remove(dialogId);
        if (vector != null) {
            vector.completeExceptionally(new AuthVectorException(vectorFailure,
                    "MAP dialog ended without a vector (" + how + ")"));
        }
    }

    // ---- MAPServiceListener — component-level fail-closed hooks ---------

    @Override
    public void onMAPMessage(MAPMessage message) {
        // Generic per-message hook; individual on*Response handlers above do the work.
    }

    @Override
    public void onErrorComponent(MAPDialog dialog, Long invokeId, MAPErrorMessage error) {
        Long dialogId = dialog.getLocalDialogId();
        MapUserError userError = MapUserError.fromCode(error == null ? null : error.getErrorCode());
        AtiCall ati = atiPending.remove(dialogId);
        if (ati != null) {
            logRefusal("ATI", userError);
            ati.future().complete(AtiResult.refused(userError));
            return;
        }
        AtsiCall atsi = atsiPending.remove(dialogId);
        if (atsi != null) {
            // TS 29.002 clause 8.11.3.3: ss-NotAvailable / informationNotAvailable say the HLR
            // holds nothing for this SS-Code — the service is not reported, nothing is refused.
            if (userError == MapUserError.SS_NOT_AVAILABLE || userError == MapUserError.INFORMATION_NOT_AVAILABLE) {
                atsi.future().complete(new TypeAnswer(MapOutcome.ANSWERED, null, null));
            } else {
                logRefusal("ATSI", userError);
                atsi.future().complete(new TypeAnswer(MapOutcome.REFUSED, null, userError));
            }
            return;
        }
        // MAP error returned by the HLR on the vector path — fail closed.
        LOG.warn("[map-verifier] error component dialogId={} invokeId={} err={}",
                dialogId, invokeId, error);
        // TS 29.002 clause 17.7.1 / 7.6.1: a returnError of SAI (unknown subscriber, …)
        // is the HLR answering without a vector.
        failPending(dialog, MapOutcome.REFUSED, AuthVectorFailure.REFUSED);
    }

    private void logRefusal(String op, MapUserError error) {
        if (error.screening()) {
            LOG.error("[map-verifier] the HLR refused {} from this gsmSCF ({}): register the address "
                    + "configured in {} on the HLR's gsmSCF allow-list (TS 29.002 clauses 8.11.1.3 / "
                    + "8.11.3.3) — fail closed", op, error, GSMSCF_ADDRESS_KEY);
        } else {
            LOG.warn("[map-verifier] the HLR answered {} with {} — fail closed", op, error);
        }
    }

    @Override
    public void onRejectComponent(MAPDialog dialog, Long invokeId, Problem problem,
                                  boolean isLocalOriginated) {
        LOG.warn("[map-verifier] reject component dialogId={} invokeId={} problem={}",
                dialog.getLocalDialogId(), invokeId, problem);
        // A reject we originated means the HLR's component was malformed; one the HLR
        // originated is its refusal of our invoke (TS 29.002 clause 7.6.1 / TCAP reject).
        failPending(dialog, MapOutcome.FAILED,
                isLocalOriginated ? AuthVectorFailure.INVALID : AuthVectorFailure.REFUSED);
    }

    @Override
    public void onInvokeTimeout(MAPDialog dialog, Long invokeId) {
        // TC invoke timed out inside the dialog — fail closed and abort (no leak).
        LOG.warn("[map-verifier] invoke timeout dialogId={} invokeId={} — aborting",
                dialog.getLocalDialogId(), invokeId);
        failPending(dialog, MapOutcome.TIMEOUT, AuthVectorFailure.UNREACHABLE);
        abortDialog(dialog);
    }

    // ---- no-op MAPDialogListener methods --------------------------------

    @Override public void onDialogDelimiter(MAPDialog d) {}
    @Override public void onDialogRequest(MAPDialog d, AddressString dest, AddressString orig,
                                          MAPExtensionContainer ext) {}
    @Override public void onDialogRequestEricsson(MAPDialog d, AddressString dest, AddressString orig,
                                                  AddressString msisdn, AddressString vlrNo) {}
    @Override public void onDialogAccept(MAPDialog d, MAPExtensionContainer ext) {}
    @Override public void onDialogClose(MAPDialog d) {}
    @Override public void onDialogNotice(MAPDialog d, MAPNoticeProblemDiagnostic diag) {}
    @Override public void onDialogRelease(MAPDialog d) {}

    // ---- no-op MAPServiceMobilityListener methods -----------------------

    @Override public void onUpdateLocationRequest(UpdateLocationRequest r) {}
    @Override public void onUpdateLocationResponse(UpdateLocationResponse r) {}
    @Override public void onCancelLocationRequest(CancelLocationRequest r) {}
    @Override public void onCancelLocationResponse(CancelLocationResponse r) {}
    @Override public void onSendIdentificationRequest(SendIdentificationRequest r) {}
    @Override public void onSendIdentificationResponse(SendIdentificationResponse r) {}
    @Override public void onUpdateGprsLocationRequest(UpdateGprsLocationRequest r) {}
    @Override public void onUpdateGprsLocationResponse(UpdateGprsLocationResponse r) {}
    @Override public void onPurgeMSRequest(PurgeMSRequest r) {}
    @Override public void onPurgeMSResponse(PurgeMSResponse r) {}
    @Override public void onSendAuthenticationInfoRequest(SendAuthenticationInfoRequest r) {}
    @Override public void onAuthenticationFailureReportRequest(AuthenticationFailureReportRequest r) {}
    @Override public void onAuthenticationFailureReportResponse(AuthenticationFailureReportResponse r) {}
    @Override public void onResetRequest(ResetRequest r) {}
    @Override public void onForwardCheckSSIndicationRequest(ForwardCheckSSIndicationRequest r) {}
    @Override public void onRestoreDataRequest(RestoreDataRequest r) {}
    @Override public void onRestoreDataResponse(RestoreDataResponse r) {}
    @Override public void onAnyTimeInterrogationRequest(AnyTimeInterrogationRequest r) {
        // This node is a gsmSCF client of the own HLR, never an HLR: an inbound ATI is
        // never answered (FS.11 Category 1 when it comes from interconnect).
        LOG.warn("[map-verifier] inbound ATI ignored — this node never answers ATI (FS.11 Cat 1)");
    }
    @Override public void onAnyTimeSubscriptionInterrogationRequest(AnyTimeSubscriptionInterrogationRequest r) {}
    @Override public void onAnyTimeModificationRequest(AnyTimeModificationRequest r) {}
    @Override public void onAnyTimeModificationResponse(AnyTimeModificationResponse r) {}
    @Override public void onProvideSubscriberInfoRequest(ProvideSubscriberInfoRequest r) {}
    /** PSI is never sent from here (TS 29.002 clause 8.11.2.1: the HLR sends it, the VLR answers). */
    @Override public void onProvideSubscriberInfoResponse(ProvideSubscriberInfoResponse r) {}
    @Override public void onInsertSubscriberDataRequest(InsertSubscriberDataRequest r) {}
    @Override public void onInsertSubscriberDataResponse(InsertSubscriberDataResponse r) {}
    @Override public void onDeleteSubscriberDataRequest(DeleteSubscriberDataRequest r) {}
    @Override public void onDeleteSubscriberDataResponse(DeleteSubscriberDataResponse r) {}
    @Override public void onCheckImeiRequest(CheckImeiRequest r) {}
    @Override public void onCheckImeiResponse(CheckImeiResponse r) {}
    @Override public void onActivateTraceModeRequest_Mobility(ActivateTraceModeRequest_Mobility r) {}
    @Override public void onActivateTraceModeResponse_Mobility(ActivateTraceModeResponse_Mobility r) {}
}
