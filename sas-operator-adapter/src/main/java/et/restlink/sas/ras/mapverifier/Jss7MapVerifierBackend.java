/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.LocationInformation;
import org.restcomm.protocols.ss7.map.api.primitives.CellGlobalIdOrServiceAreaIdOrLAI;
import et.restlink.sas.model.LocationEvidence;
import et.restlink.sas.fsm.SasTimeouts;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.ras.authvector.AuthVector;
import et.restlink.sas.ras.authvector.AuthVectorBackend;
import et.restlink.sas.ras.authvector.AuthVectorException;
import et.restlink.sas.ras.authvector.AuthVectorFailure;
import et.restlink.sas.model.FallbackReason;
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
import org.restcomm.protocols.ss7.map.api.MAPProvider;
import org.restcomm.protocols.ss7.map.api.errors.MAPErrorMessage;
import org.restcomm.protocols.ss7.map.api.dialog.MAPAbortProviderReason;
import org.restcomm.protocols.ss7.map.api.dialog.MAPAbortSource;
import org.restcomm.protocols.ss7.map.api.dialog.MAPNoticeProblemDiagnostic;
import org.restcomm.protocols.ss7.map.api.dialog.MAPRefuseReason;
import org.restcomm.protocols.ss7.map.api.dialog.MAPUserAbortChoice;
import org.restcomm.protocols.ss7.map.api.primitives.AddressString;
import org.restcomm.protocols.ss7.map.api.primitives.IMSI;
import org.restcomm.protocols.ss7.map.api.primitives.MAPExtensionContainer;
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
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.DomainType;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.ProvideSubscriberInfoRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.ProvideSubscriberInfoResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.RequestedInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberState;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberStateChoice;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.DeleteSubscriberDataRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.DeleteSubscriberDataResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.InsertSubscriberDataRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.InsertSubscriberDataResponse;
import org.restcomm.protocols.ss7.sccp.impl.parameter.BCDEvenEncodingScheme;
import org.restcomm.protocols.ss7.sccp.impl.parameter.ParameterFactoryImpl;
import org.restcomm.protocols.ss7.sccp.parameter.GlobalTitle;
import org.restcomm.protocols.ss7.sccp.parameter.SccpAddress;
import org.restcomm.protocols.ss7.tcap.asn.comp.Problem;

import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Real MAP verifier backend over a jSS7 (coral-valley) stack.
 *
 * <p>Cloned from the {@code map/load} USSD harness pattern: build the stack with
 * {@link Ss7StackBuilder}, register a {@link MAPServiceMobilityListener} +
 * {@link MAPDialogListener}, then drive one TCAP dialog per stage.</p>
 *
 * <p><strong>FS.11 invariants (never regress):</strong></p>
 * <ul>
 *   <li>PSI ({@code provideSubscriberInfo}, Cat 2.1) for reachable + location.</li>
 *   <li>SAI ({@code sendAuthenticationInfo}, Cat 3.2) for SIM-swap freshness.</li>
 *   <li><strong>Never ATI</strong> on interconnect (Cat 1) — this backend only ever
 *       opens {@code subscriberInfoEnquiryContext} and {@code infoRetrievalContext}
 *       dialogs against the operator's OWN HLR/HSS.</li>
 *   <li>Fail-closed: any timeout / reject / abort ⇒ {@link FallbackReason}.</li>
 *   <li>One dialog per stage; abort on timeout (no dialog leaks).</li>
 * </ul>
 */
public final class Jss7MapVerifierBackend
        implements MapVerifierBackend, AuthVectorBackend,
        MAPServiceMobilityListener, MAPDialogListener {

    private static final Logger LOG = LogManager.getLogger(Jss7MapVerifierBackend.class);

    private static final RoutingIndicator ROUTING = RoutingIndicator.ROUTING_BASED_ON_GLOBAL_TITLE;
    private static final int HLR_SSN = 6;

    private final Path configPath;
    private final String hlrGt;
    private final String localGt;

    private volatile Ss7Stack stack;
    private volatile MAPProvider mapProvider;
    private volatile boolean started;

    private final Map<Long, CompletableFuture<VerificationEvidence>> psiPending = new ConcurrentHashMap<>();
    private final Map<Long, CompletableFuture<Boolean>> saiPending = new ConcurrentHashMap<>();

    /**
     * Entitlement-path SAI exchanges (Phase 1b/1c). Kept apart from {@link #saiPending}
     * so a vector request and a freshness probe on the same dialog can never complete
     * each other's future.
     */
    private final Map<Long, CompletableFuture<AuthVector>> vectorPending =
            new ConcurrentHashMap<>();

    public Jss7MapVerifierBackend(Path configPath, String hlrGt, String localGt) {
        this.configPath = configPath;
        this.hlrGt = hlrGt;
        this.localGt = localGt;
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
            LOG.info("[map-verifier] jSS7 stack started — HLR GT={} (PSI+SAI, no ATI)", hlrGt);
        } catch (Exception e) {
            LOG.error("[map-verifier] jSS7 stack failed to start — verifier will fail-closed", e);
            started = false;
        }
    }

    public synchronized void stop() {
        started = false;
        psiPending.values().forEach(f ->
                f.complete(VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, "MAP")));
        psiPending.clear();
        saiPending.values().forEach(f -> f.complete(Boolean.FALSE));
        saiPending.clear();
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

    @Override
    public CompletableFuture<VerificationEvidence> verify(String msisdn, String imsi,
                                                          AccessTech accessTech, long nowMs) {
        if (!started || mapProvider == null) {
            return CompletableFuture.completedFuture(
                    VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, "MAP"));
        }
        long deadline = nowMs + SasTimeouts.MAP_MS;
        return CompletableFuture.supplyAsync(() -> {
            try {
                VerificationEvidence psi = runPsi(imsi, deadline);
                if (psi.failed()) {
                    return psi;
                }
                boolean fresh = runSai(imsi, deadline);
                return VerificationEvidence.ok(psi.reachable(), fresh,
                        psi.locationPlausible(), "MAP:PSI+SAI").withLocation(psi.location());
            } catch (Exception e) {
                LOG.warn("[map-verifier] verify failed msisdn={} — fail-closed", msisdn, e);
                return VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, "MAP");
            }
        });
    }

    private VerificationEvidence runPsi(String imsi, long deadline) throws Exception {
        long budget = deadline - System.currentTimeMillis();
        if (budget <= 0) {
            return VerificationEvidence.fail(FallbackReason.VERIFY_TIMEOUT, "MAP");
        }
        MAPDialogMobility dialog = openDialog(MAPApplicationContextName.subscriberInfoEnquiryContext);
        Long dialogId = dialog.getLocalDialogId();
        CompletableFuture<VerificationEvidence> future = new CompletableFuture<>();
        psiPending.put(dialogId, future);
        try {
            IMSI imsiParam = mapProvider.getMAPParameterFactory().createIMSI(imsi);
            RequestedInfo requestedInfo = mapProvider.getMAPParameterFactory().createRequestedInfo(
                    true,               // locationInformation
                    true,               // subscriberState
                    null,               // extensionContainer
                    false,              // currentLocation
                    DomainType.psDomain,
                    false,              // imei
                    false,              // msClassmark
                    false,              // mnpRequestedInfo
                    false);             // locationInformationEPSSupported
            dialog.addProvideSubscriberInfoRequest(imsiParam, null, requestedInfo, null, null);
            dialog.send();
            return future.get(budget, TimeUnit.MILLISECONDS);
        } catch (TimeoutException te) {
            abortDialog(dialog);
            return VerificationEvidence.fail(FallbackReason.VERIFY_TIMEOUT, "MAP");
        } finally {
            psiPending.remove(dialogId);
        }
    }

    private boolean runSai(String imsi, long deadline) throws Exception {
        long budget = deadline - System.currentTimeMillis();
        if (budget <= 0) {
            return false;
        }
        MAPDialogMobility dialog = openDialog(MAPApplicationContextName.infoRetrievalContext);
        Long dialogId = dialog.getLocalDialogId();
        CompletableFuture<Boolean> future = new CompletableFuture<>();
        saiPending.put(dialogId, future);
        try {
            IMSI imsiParam = mapProvider.getMAPParameterFactory().createIMSI(imsi);
            dialog.addSendAuthenticationInfoRequest(imsiParam, 1, false, true, null, null,
                    null, null, null, false, false);
            dialog.send();
            Boolean fresh = future.get(budget, TimeUnit.MILLISECONDS);
            return Boolean.TRUE.equals(fresh);
        } catch (TimeoutException te) {
            abortDialog(dialog);
            return false;
        } finally {
            saiPending.remove(dialogId);
        }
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

    private MAPDialogMobility openDialog(MAPApplicationContextName ctxName) throws MAPException {
        MAPApplicationContext ctx = MAPApplicationContext.getInstance(ctxName,
                MAPApplicationContextVersion.version3);
        SccpAddress localAddr = gtAddress(localGt);
        SccpAddress hlrAddr = gtAddress(hlrGt);
        return mapProvider.getMAPServiceMobility()
                .createNewDialog(ctx, localAddr, null, hlrAddr, null);
    }

    private SccpAddress gtAddress(String digits) {
        return gtAddress(digits, HLR_SSN);
    }

    /**
     * @param ssn service selector for the endpoint — 6 (HLR) for PSI/SAI, 3 (OAM)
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

    // ---- MAPServiceMobilityListener — the two responses we care about ----

    @Override
    public void onProvideSubscriberInfoResponse(ProvideSubscriberInfoResponse resp) {
        MAPDialog dialog = resp.getMAPDialog();
        Long dialogId = dialog.getLocalDialogId();
        CompletableFuture<VerificationEvidence> future = psiPending.get(dialogId);
        if (future == null) {
            return;
        }
        try {
            SubscriberInfo info = resp.getSubscriberInfo();
            boolean reachable = false;
            boolean locationPlausible = false;
            if (info != null) {
                SubscriberState state = info.getSubscriberState();
                if (state != null && state.getSubscriberStateChoice() != null) {
                    SubscriberStateChoice choice = state.getSubscriberStateChoice();
                    reachable = choice == SubscriberStateChoice.assumedIdle
                            || choice == SubscriberStateChoice.camelBusy;
                }
                locationPlausible = info.getLocationInformation() != null;
            }
            dialog.release();
            future.complete(VerificationEvidence.ok(reachable, false, locationPlausible, "MAP:PSI")
                    .withLocation(info == null ? null : locationEvidence(info.getLocationInformation())));
        } catch (Exception e) {
            future.complete(VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, "MAP"));
        }
    }

    /**
     * Location evidence metadata from a PSI answer (layered ADR R8): the age of the last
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

    @Override
    public void onSendAuthenticationInfoResponse(SendAuthenticationInfoResponse resp) {
        MAPDialog dialog = resp.getMAPDialog();
        Long dialogId = dialog.getLocalDialogId();
        CompletableFuture<AuthVector> vectorFuture = vectorPending.remove(dialogId);
        CompletableFuture<Boolean> future = saiPending.get(dialogId);
        if (vectorFuture == null && future == null) {
            return;
        }
        try {
            boolean fresh = resp.getAuthenticationSetList() != null
                    || resp.getEpsAuthenticationSetList() != null;
            dialog.release();
            if (vectorFuture != null) {
                // Entitlement path: hand the vector over, or refuse. A GSM triplet set
                // cannot ground EAP-AKA, so it is a refusal and never a downgrade.
                try {
                    vectorFuture.complete(toAuthVector(resp));
                } catch (RuntimeException e) {
                    vectorFuture.completeExceptionally(e);
                }
            }
            if (future != null) {
                future.complete(fresh);
            }
        } catch (Exception e) {
            if (vectorFuture != null) {
                vectorFuture.completeExceptionally(e instanceof AuthVectorException ? e
                        : new AuthVectorException(AuthVectorFailure.UNREACHABLE,
                                "SAI answer could not be taken", e));
            }
            if (future != null) {
                future.complete(Boolean.FALSE);
            }
        }
    }

    // ---- MAPDialogListener — fail-closed on any abnormal end -------------

    @Override
    public void onDialogTimeout(MAPDialog dialog) {
        failPending(dialog, FallbackReason.VERIFY_TIMEOUT, AuthVectorFailure.UNREACHABLE);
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
        failPending(dialog, FallbackReason.VERIFY_ERROR, AuthVectorFailure.UNREACHABLE);
    }

    @Override
    public void onDialogUserAbort(MAPDialog dialog, MAPUserAbortChoice choice,
                                  MAPExtensionContainer ext) {
        failPending(dialog, FallbackReason.VERIFY_ERROR, AuthVectorFailure.UNREACHABLE);
    }

    @Override
    public void onDialogProviderAbort(MAPDialog dialog, MAPAbortProviderReason reason,
                                      MAPAbortSource source, MAPExtensionContainer ext) {
        failPending(dialog, FallbackReason.VERIFY_ERROR, AuthVectorFailure.UNREACHABLE);
    }

    /**
     * @param vectorFailure the typed cause for a pending vector request: a dialog that
     *                      was rejected, aborted or timed out gave no answer
     *                      ({@link AuthVectorFailure#UNREACHABLE}); an error component is
     *                      the HLR's answer ({@link AuthVectorFailure#REFUSED})
     */
    private void failPending(MAPDialog dialog, FallbackReason why, AuthVectorFailure vectorFailure) {
        Long dialogId = dialog.getLocalDialogId();
        CompletableFuture<VerificationEvidence> psi = psiPending.remove(dialogId);
        if (psi != null) {
            psi.complete(VerificationEvidence.fail(why, "MAP"));
        }
        CompletableFuture<Boolean> sai = saiPending.remove(dialogId);
        if (sai != null) {
            sai.complete(Boolean.FALSE);
        }
        // Entitlement path: a returnError / reject / abort is a final "no vector" now,
        // not after the 2 s budget.
        CompletableFuture<AuthVector> vector = vectorPending.remove(dialogId);
        if (vector != null) {
            vector.completeExceptionally(new AuthVectorException(vectorFailure,
                    "MAP dialog ended without a vector (" + why + ")"));
        }
    }

    // ---- MAPServiceListener — component-level fail-closed hooks ---------

    @Override
    public void onMAPMessage(MAPMessage message) {
        // Generic per-message hook; individual on*Response handlers above do the work.
    }

    @Override
    public void onErrorComponent(MAPDialog dialog, Long invokeId, MAPErrorMessage error) {
        // MAP error returned by the HLR/HSS — fail closed.
        LOG.warn("[map-verifier] error component dialogId={} invokeId={} err={}",
                dialog.getLocalDialogId(), invokeId, error);
        // TS 29.002 clause 17.7.1 / 7.6.1: a returnError of SAI (unknown subscriber, …)
        // is the HLR answering without a vector.
        failPending(dialog, FallbackReason.VERIFY_ERROR, AuthVectorFailure.REFUSED);
    }

    @Override
    public void onRejectComponent(MAPDialog dialog, Long invokeId, Problem problem,
                                  boolean isLocalOriginated) {
        LOG.warn("[map-verifier] reject component dialogId={} invokeId={} problem={}",
                dialog.getLocalDialogId(), invokeId, problem);
        // A reject we originated means the HLR's component was malformed; one the HLR
        // originated is its refusal of our invoke (TS 29.002 clause 7.6.1 / TCAP reject).
        failPending(dialog, FallbackReason.VERIFY_ERROR,
                isLocalOriginated ? AuthVectorFailure.INVALID : AuthVectorFailure.REFUSED);
    }

    @Override
    public void onInvokeTimeout(MAPDialog dialog, Long invokeId) {
        // TC invoke timed out inside the dialog — fail closed and abort (no leak).
        LOG.warn("[map-verifier] invoke timeout dialogId={} invokeId={} — aborting",
                dialog.getLocalDialogId(), invokeId);
        failPending(dialog, FallbackReason.VERIFY_TIMEOUT, AuthVectorFailure.UNREACHABLE);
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
        // FS.11 Cat 1 — never answer / never originate ATI on interconnect.
        LOG.warn("[map-verifier] inbound ATI rejected (FS.11 Cat 1)");
    }
    @Override public void onAnyTimeInterrogationResponse(AnyTimeInterrogationResponse r) {}
    @Override public void onAnyTimeSubscriptionInterrogationRequest(AnyTimeSubscriptionInterrogationRequest r) {}
    @Override public void onAnyTimeSubscriptionInterrogationResponse(AnyTimeSubscriptionInterrogationResponse r) {}
    @Override public void onAnyTimeModificationRequest(AnyTimeModificationRequest r) {}
    @Override public void onAnyTimeModificationResponse(AnyTimeModificationResponse r) {}
    @Override public void onProvideSubscriberInfoRequest(ProvideSubscriberInfoRequest r) {}
    @Override public void onInsertSubscriberDataRequest(InsertSubscriberDataRequest r) {}
    @Override public void onInsertSubscriberDataResponse(InsertSubscriberDataResponse r) {}
    @Override public void onDeleteSubscriberDataRequest(DeleteSubscriberDataRequest r) {}
    @Override public void onDeleteSubscriberDataResponse(DeleteSubscriberDataResponse r) {}
    @Override public void onCheckImeiRequest(CheckImeiRequest r) {}
    @Override public void onCheckImeiResponse(CheckImeiResponse r) {}
    @Override public void onActivateTraceModeRequest_Mobility(ActivateTraceModeRequest_Mobility r) {}
    @Override public void onActivateTraceModeResponse_Mobility(ActivateTraceModeResponse_Mobility r) {}
}
