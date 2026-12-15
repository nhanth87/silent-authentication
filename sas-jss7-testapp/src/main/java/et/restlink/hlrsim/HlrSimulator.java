/*
 * Simulated home HLR for the Silent Auth SAS lab (Restlink, Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.hlrsim;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.restcomm.protocols.ss7.config.Ss7Stack;
import org.restcomm.protocols.ss7.config.Ss7StackBuilder;
import org.restcomm.protocols.ss7.map.api.MAPDialog;
import org.restcomm.protocols.ss7.map.api.MAPDialogListener;
import org.restcomm.protocols.ss7.map.api.MAPException;
import org.restcomm.protocols.ss7.map.api.MAPProvider;
import org.restcomm.protocols.ss7.map.api.dialog.MAPNoticeProblemDiagnostic;
import org.restcomm.protocols.ss7.map.api.dialog.MAPRefuseReason;
import org.restcomm.protocols.ss7.map.api.dialog.MAPUserAbortChoice;
import org.restcomm.protocols.ss7.map.api.errors.MAPErrorMessage;
import org.restcomm.protocols.ss7.map.api.primitives.AddressNature;
import org.restcomm.protocols.ss7.map.api.primitives.CellGlobalIdOrServiceAreaIdOrLAI;
import org.restcomm.protocols.ss7.map.api.primitives.ISDNAddressString;
import org.restcomm.protocols.ss7.map.api.primitives.MAPExtensionContainer;
import org.restcomm.protocols.ss7.map.api.primitives.NetworkResource;
import org.restcomm.protocols.ss7.map.api.primitives.NumberingPlan;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPDialogMobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPServiceMobilityListener;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationQuintuplet;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationSetList;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationTriplet;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.QuintupletList;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.ReSynchronisationInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.SendAuthenticationInfoRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.TripletList;
import org.restcomm.protocols.ss7.map.api.service.oam.MAPDialogOam;
import org.restcomm.protocols.ss7.map.api.service.oam.MAPServiceOamListener;
import org.restcomm.protocols.ss7.map.api.service.oam.SendImsiRequest;
import org.restcomm.protocols.ss7.map.api.service.oam.SendImsiResponse;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeInterrogationRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.LocationInformation;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.ProvideSubscriberInfoRequest;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberState;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberStateChoice;
import org.restcomm.protocols.ss7.tcap.asn.ApplicationContextName;
import org.restcomm.protocols.ss7.tcap.asn.comp.Problem;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;

/**
 * Simulated home HLR over a jSS7 SERVER-side stack.
 *
 * <p>Answers exactly what the SAS {@code Jss7MapVerifierBackend} asks:</p>
 * <ul>
 *   <li><b>PSI</b> (provideSubscriberInfo v3): ReturnResultLast carrying
 *       subscriberState=assumedIdle + locationInformation (LAI 636-01-100)
 *       while attached; while detached returnError(systemFailure) — TS 29.002
 *       does not list absentSubscriber among PSI errors, so systemFailure is
 *       the clean mapping.</li>
 *   <li><b>SAI</b> (sendAuthenticationInfo v3): N fabricated triplets
 *       (random RAND/SRES/Kc); with vectors=0 returnError(systemFailure).</li>
 *   <li><b>ATI</b> (anyTimeInterrogation): logged then dropped silently —
 *       FS.11 Cat 1 demo, never answered.</li>
 * </ul>
 *
 * <p>Server wiring mirrors the coral-valley map/load harness ss7-server.json:
 * SCTP link type=server listening on the configured port, M3UA AS in IPSP
 * server role (routing context 0, matching sas ss7-sas.json), SCCP point code
 * 2 serving SSN 6 (HLR), bounded TCAP dialog timers like the SAS side.</p>
 */
public final class HlrSimulator
        implements MAPServiceMobilityListener, MAPServiceOamListener, MAPDialogListener {

    private static final Logger LOG = LogManager.getLogger(HlrSimulator.class);

    public static final String STACK_NAME = "hlr-sim";
    public static final int LOCAL_PC = 2;
    public static final int REMOTE_PC = 1;
    public static final int HLR_SSN = 6;

    /**
     * SSN 3 = OAM. TS 29.002 puts {@code sendImsi} on the network-management service
     * selector, not on the HLR's — a simulator that answers only SSN 6 is blind to
     * the number-to-IMSI query the entitlement service depends on.
     */
    public static final int OAM_SSN = 3;

    private final String host;
    private final int listenPort;
    private final int peerPort;
    private final SimState state;

    /**
     * The gsmSCF addresses (E.164 digits) whose ATI / ATSI this HLR answers (TS 29.002 clause
     * 8.11.1.3). The lab default is the address the lab sas-ecs configures as its gsmSCF.
     */
    public static final String LAB_GSMSCF = "251911000099";
    private volatile java.util.Set<String> allowedGsmScf = java.util.Set.of(LAB_GSMSCF);

    /** Replaces the gsmSCF allow-list (digits only). */
    public void setAllowedGsmScf(java.util.Set<String> digits) {
        this.allowedGsmScf = java.util.Set.copyOf(digits);
    }
    private final MessageLog log = new MessageLog();
    private final SecureRandom random = new SecureRandom();

    private volatile Ss7Stack stack;
    private volatile MAPProvider mapProvider;
    private volatile boolean started;

    public HlrSimulator(String host, int listenPort, int peerPort) {
        this(host, listenPort, peerPort, new SimState());
    }

    /** As above with explicit subscriber data (vector mode, lab K/OPc/AMF/SQN). */
    public HlrSimulator(String host, int listenPort, int peerPort, SimState state) {
        this.state = state;
        this.host = host;
        this.listenPort = listenPort;
        this.peerPort = peerPort;
    }

    /** Server-side stack JSON — same document shape as ss7-sas.json / map-load ss7-server.json. */
    public String configJson() {
        StringBuilder b = new StringBuilder();
        b.append("{\n");
        b.append("  \"stackName\": \"").append(STACK_NAME).append("\",\n");
        b.append("  \"protocols\": { \"map\": true, \"cap\": false },\n");
        b.append("  \"sctp\": {\n");
        b.append("    \"backend\": \"netty_kernel\",\n");
        b.append("    \"connectDelay\": 1000,\n");
        b.append("    \"workerThreads\": 4,\n");
        b.append("    \"links\": [\n");
        b.append("      { \"name\": \"hlrLink\", \"type\": \"server\", \"local\": \"")
                .append(host).append(':').append(listenPort)
                .append("\", \"peer\": \"").append(host).append(':').append(peerPort).append("\" }\n");
        b.append("    ]\n");
        b.append("  },\n");
        b.append("  \"m3ua\": {\n");
        b.append("    \"as\": [\n");
        b.append("      { \"name\": \"HLR-AS\", \"mode\": \"loadshare\", \"functionality\": \"ipsp\", \"ipsp\": \"server\",\n");
        b.append("        \"routingContext\": 0, \"links\": [\"hlrLink\"] }\n");
        b.append("    ],\n");
        b.append("    \"routes\": [\n");
        b.append("      { \"to\": { \"dpc\": ").append(REMOTE_PC).append(", \"opc\": ").append(LOCAL_PC)
                .append(" }, \"via\": \"HLR-AS\" }\n");
        b.append("    ]\n");
        b.append("  },\n");
        b.append("  \"sccp\": {\n");
        b.append("    \"localPoints\": [\n");
        b.append("      { \"pc\": ").append(LOCAL_PC).append(", \"networkIndicator\": \"national\", \"networkId\": 0,\n");
        b.append("        \"reachablePointCodes\": [").append(REMOTE_PC).append("] }\n");
        b.append("    ],\n");
        b.append("    \"routing\": [\n");
        // Both service selectors are routed explicitly: sendAuthenticationInfo rides
        // SSN 6 (HLR) while sendImsi rides SSN 3 (OAM). A rule without an SSN matches
        // neither once the peer starts sending both.
        b.append("      { \"from\": \"remote\", \"match\": { \"gt\": \"*\" }, \"to\": { \"pc\": ")
                .append(LOCAL_PC).append(", \"ssn\": ").append(HLR_SSN).append(" } },\n");
        b.append("      { \"from\": \"remote\", \"match\": { \"gt\": \"*\" }, \"to\": { \"pc\": ")
                .append(LOCAL_PC).append(", \"ssn\": ").append(OAM_SSN).append(" } },\n");
        b.append("      { \"from\": \"local\",  \"match\": { \"gt\": \"*\" }, \"to\": { \"pc\": ")
                .append(REMOTE_PC).append(", \"ssn\": ").append(HLR_SSN).append(" } },\n");
        b.append("      { \"from\": \"local\",  \"match\": { \"gt\": \"*\" }, \"to\": { \"pc\": ")
                .append(REMOTE_PC).append(", \"ssn\": ").append(OAM_SSN).append(" } }\n");
        b.append("    ]\n");
        b.append("  },\n");
        b.append("  \"tcap\": { \"dialogIdleTimeout\": 5000, \"invokeTimeout\": 2500, \"maxDialogs\": 1000 },\n");
        b.append("  \"services\": [ { \"name\": \"hlr\", \"ssn\": ").append(HLR_SSN)
                .append(", \"protocol\": \"map\" }, { \"name\": \"oam\", \"ssn\": ")
                .append(OAM_SSN).append(", \"protocol\": \"map\" } ]\n");
        b.append("}\n");
        return b.toString();
    }

    public synchronized void start() throws Exception {
        if (started) {
            return;
        }
        stack = Ss7StackBuilder.buildFromJson(configJson());
        mapProvider = stack.mapProvider();
        if (mapProvider == null) {
            throw new IllegalStateException("jSS7 stack has no MAP provider");
        }
        mapProvider.getMAPServiceMobility().addMAPServiceListener(this);
        mapProvider.getMAPServiceOam().addMAPServiceListener(this);
        // This jSS7 fork requires an explicitly activated service: MAPStackImpl.start()
        // brings up TCAP and the provider but never calls MAPServiceBase.activate(), so
        // without this the stack answers an inbound SendIMSI with a TCAP abort
        // ("ApplicationContextName of non activated MAPService is received").
        mapProvider.getMAPServiceMobility().activate();
        mapProvider.getMAPServiceOam().activate();
        mapProvider.addMAPDialogListener(this);
        started = true;
        LOG.info("[hlr-sim] jSS7 server stack up — SCTP {}:{} (peer {}:{}), PC {}, SSN {}",
                host, listenPort, host, peerPort, LOCAL_PC, HLR_SSN);
    }

    public synchronized void stop() {
        started = false;
        if (stack != null) {
            stack.stop();
            stack = null;
        }
        mapProvider = null;
        LOG.info("[hlr-sim] jSS7 server stack stopped");
    }

    public boolean isStarted() {
        return started;
    }

    /** True once the loopback SCTP association toward the client is ESTABLISHED. */
    public boolean associationConnected() {
        Ss7Stack s = stack;
        if (s == null) {
            return false;
        }
        try {
            var assoc = s.sctpManagement().getAssociation("hlrLink");
            return assoc != null && assoc.isConnected();
        } catch (Exception e) {
            return false;
        }
    }

    public SimState state() {
        return state;
    }

    public MessageLog log() {
        return log;
    }

    // ---- inbound PSI — not an HLR operation -------------------------------

    /**
     * TS 29.002 clause 8.11.2.1: MAP-PROVIDE-SUBSCRIBER-INFO requests information from the
     * VLR, SGSN or MME; the HLR sends it, it does not answer it. A conformant HLR leaves a PSI
     * addressed to it unanswered, and so does this simulator, so a client that sends PSI to the
     * HLR fails here as it would against the operator's HLR (it used to pass in the lab).
     */
    @Override
    public void onProvideSubscriberInfoRequest(ProvideSubscriberInfoRequest req) {
        MAPDialogMobility dialog = req.getMAPDialog();
        try {
            dialog.processInvokeWithoutAnswer(req.getInvokeId());
        } catch (Exception e) {
            LOG.debug("[hlr-sim] processInvokeWithoutAnswer failed: {}", e.toString());
        }
        LOG.warn("[hlr-sim] PSI addressed to the HLR left unanswered (TS 29.002 clause 8.11.2.1: the VLR answers PSI)");
        log.add(new MessageLog.Entry(Instant.now(), "IN", "provideSubscriberInfo",
                dialog.getLocalDialogId(), "DROPPED", "PSI is answered by the VLR, not the HLR"));
    }

    // ---- inbound SAI -------------------------------------------------------

    /**
     * SAI (TS 29.002 sendAuthenticationInfo v3) — answers with <b>UMTS quintuplets</b>
     * (RAND, XRES, CK, IK, AUTN), because the TS.43 entitlement path is EAP-AKA and
     * EAP-AKA needs CK/IK.
     *
     * <p>By default the quintuplets are computed with MILENAGE from the subscriber's
     * K/OPc and sequence number, AUTN included (3GPP TS 33.102 clause 6.3.2) — see
     * {@link SimState}. When the request carries re-synchronisation info (RAND + AUTS,
     * clause 6.3.5) the sequence number is resynchronised first; an AUTS that does not
     * verify gets an error component and no vectors.</p>
     */
    @Override
    public void onSendAuthenticationInfoRequest(SendAuthenticationInfoRequest req) {
        MAPDialogMobility dialog = req.getMAPDialog();
        long invokeId = req.getInvokeId();
        try {
            String imsi = req.getImsi().getData();
            SimState.Subscriber subscriber = state.byImsi(imsi).orElse(null);
            if (subscriber == null) {
                systemFailure(dialog, invokeId, "sendAuthenticationInfo", "unknown IMSI");
                return;
            }
            if (!subscriber.attached()) {
                systemFailure(dialog, invokeId, "sendAuthenticationInfo", "detached");
                return;
            }
            if (state.vectors() <= 0) {
                systemFailure(dialog, invokeId, "sendAuthenticationInfo", "vectors=0");
                return;
            }
            String resyncNote = "";
            ReSynchronisationInfo resync = req.getReSynchronisationInfo();
            if (resync != null) {
                // The outcome is logged; RAND, AUTS and the sequence numbers are not.
                AkaAuthCentre.Resync outcome =
                        state.resynchronise(subscriber, resync.getRand(), resync.getAuts());
                if (outcome == AkaAuthCentre.Resync.REJECTED) {
                    // Fail closed: same error mapping as the other refusals of this simulator.
                    systemFailure(dialog, invokeId, "sendAuthenticationInfo", "re-synchronisation refused");
                    return;
                }
                resyncNote = " resync=" + outcome;
            }
            int requested = Math.max(1, req.getNumberOfRequestedVectors());
            int count = Math.min(requested, state.vectors());
            var pf = mapProvider.getMAPParameterFactory();

            ArrayList<byte[]> rands = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                rands.add(randomBytes(16));
            }
            ArrayList<AuthenticationQuintuplet> quintuplets = new ArrayList<>(count);
            for (byte[][] q : state.mintQuintuplets(subscriber, rands)) {
                quintuplets.add(pf.createAuthenticationQuintuplet(
                        q[0],   // RAND
                        q[1],   // XRES
                        q[2],   // CK
                        q[3],   // IK
                        q[4])); // AUTN
            }
            AuthenticationSetList sets = pf.createAuthenticationSetList(
                    pf.createQuintupletList(quintuplets));
            dialog.addSendAuthenticationInfoResponse(invokeId, sets, null, null, null);
            dialog.close(false);
            log.add(new MessageLog.Entry(Instant.now(), "OUT", "sendAuthenticationInfo",
                    dialog.getLocalDialogId(), "ReturnResultLast",
                    count + " quintuplet(s) imsi=" + mask(imsi) + resyncNote));
        } catch (MAPException e) {
            LOG.warn("[hlr-sim] failed answering sendAuthenticationInfo", e);
        }
    }

    // ---- inbound SendIMSI --------------------------------------------------

    /**
     * {@code SendIMSI} (TS 29.002, {@code service.mobility.oam}) — the number → IMSI
     * direction. This is what the entitlement service uses to check a claimed MSISDN
     * against the IMSI an EAP exchange proved.
     *
     * <p>Deliberately <b>not</b> SRI-SM: with SMS Home Routing enabled SRI-SM answers
     * with a correlation ID or a routing proxy, not a number, so binding on it produces
     * a spurious match (plan §3.3).</p>
     */
    @Override
    public void onSendImsiRequest(SendImsiRequest req) {
        MAPDialogOam dialog = (MAPDialogOam) req.getMAPDialog();
        long invokeId = req.getInvokeId();
        try {
            ISDNAddressString requested = req.getMsisdn();
            String msisdn = requested == null ? "" : requested.getAddress();
            SimState.Subscriber subscriber = state.byMsisdn(msisdn).orElse(null);
            if (subscriber == null) {
                systemFailure(req.getMAPDialog(), invokeId, "sendImsi", "unknown MSISDN");
                return;
            }
            var pf = mapProvider.getMAPParameterFactory();
            dialog.addSendImsiResponse(invokeId, pf.createIMSI(subscriber.imsi()));
            dialog.close(false);
            log.add(new MessageLog.Entry(Instant.now(), "OUT", "sendImsi",
                    dialog.getLocalDialogId(), "ReturnResultLast",
                    "msisdn=" + msisdn + " imsi=" + mask(subscriber.imsi())));
        } catch (MAPException e) {
            LOG.warn("[hlr-sim] failed answering sendImsi", e);
        }
    }

    @Override
    public void onSendImsiResponse(SendImsiResponse r) {
        // This simulator is the HLR: it originates SendIMSI, never answers one.
    }

    // ---- remaining OAM operations: logged and dropped ------------------------
    //
    // SendIMSI is the only OAM op the entitlement lab needs. Everything else the OAM
    // service can deliver here is trace/activation management, which this simulator has
    // no business answering — same treatment as ATI: log it, drop it, never act on it.
    // (MAPServiceOamListener only has four methods, two of which are the _Oam trace
    // variants named in this fork.)
    @Override
    public void onActivateTraceModeRequest_Oam(
            org.restcomm.protocols.ss7.map.api.service.oam.ActivateTraceModeRequest_Oam req) {
        drop("activateTraceMode");
    }

    @Override
    public void onActivateTraceModeResponse_Oam(
            org.restcomm.protocols.ss7.map.api.service.oam.ActivateTraceModeResponse_Oam r) {
        // client side
    }

    private void drop(String op) {
        log.add(new MessageLog.Entry(Instant.now(), "IN", op, 0L, "DROPPED", "not simulated"));
    }

    /** TS 29.002 has no absentSubscriber for these ops, so systemFailure is the mapping. */
    private void systemFailure(org.restcomm.protocols.ss7.map.api.MAPDialog dialog,
                              long invokeId, String op, String reason) {
        try {
            MAPErrorMessage err = mapProvider.getMAPErrorMessageFactory()
                    .createMAPErrorMessageSystemFailure(3, NetworkResource.hlr, null, null);
            dialog.sendErrorComponent(invokeId, err);
            dialog.close(false);
            log.add(new MessageLog.Entry(Instant.now(), "IN", op,
                    dialog.getLocalDialogId(), "ERROR systemFailure", reason));
        } catch (MAPException e) {
            LOG.warn("[hlr-sim] failed sending errorComponent for {}", op, e);
        }
    }

    /** Never log a full IMSI. */
    private static String mask(String imsi) {
        if (imsi == null || imsi.length() < 6) {
            return "***";
        }
        return imsi.substring(0, 3) + "****" + imsi.substring(imsi.length() - 2);
    }

    private byte[] randomBytes(int len) {
        byte[] out = new byte[len];
        random.nextBytes(out);
        return out;
    }

    // ---- inbound ATI — answered only for an allow-listed gsmSCF -------------

    /**
     * MAP-ANY-TIME-INTERROGATION (TS 29.002 clause 8.11.1): the gsmSCF asks the HLR for the
     * subscriber state, the location and, with the v3 context, the IMEI. Clause 8.11.1.3: the
     * HLR may screen on the gsmSCF-Address; this simulator answers only the addresses given
     * with {@code --gsmscf-allow} and answers any other with the error ATI-NotAllowed (49).
     * An operator-internal gsmSCF is the only caller; ATI from interconnect is FS.11 Category 1
     * and is screened at the operator's border, not here.
     */
    @Override
    public void onAnyTimeInterrogationRequest(AnyTimeInterrogationRequest req) {
        MAPDialogMobility dialog = req.getMAPDialog();
        long invokeId = req.getInvokeId();
        String gsmScf = req.getGsmSCFAddress() == null ? "" : req.getGsmSCFAddress().getAddress();
        try {
            if (!allowedGsmScf.contains(gsmScf)) {
                dialog.sendErrorComponent(invokeId, mapProvider.getMAPErrorMessageFactory()
                        .createMAPErrorMessageExtensionContainer(49L, null));    // ATI-NotAllowed
                dialog.close(false);
                log.add(new MessageLog.Entry(Instant.now(), "IN", "anyTimeInterrogation",
                        dialog.getLocalDialogId(), "ERROR atiNotAllowed", "gsmSCF not allow-listed"));
                return;
            }
            String msisdn = req.getSubscriberIdentity() != null && req.getSubscriberIdentity().getMSISDN() != null
                    ? req.getSubscriberIdentity().getMSISDN().getAddress() : null;
            SimState.Subscriber subscriber = msisdn == null ? null : state.byMsisdn(msisdn).orElse(null);
            if (subscriber == null) {
                dialog.sendErrorComponent(invokeId, mapProvider.getMAPErrorMessageFactory()
                        .createMAPErrorMessageUnknownSubscriber(null, null));
                dialog.close(false);
                log.add(new MessageLog.Entry(Instant.now(), "IN", "anyTimeInterrogation",
                        dialog.getLocalDialogId(), "ERROR unknownSubscriber", "no such number"));
                return;
            }
            var asked = req.getRequestedInfo();
            var pf = mapProvider.getMAPParameterFactory();
            LocationInformation loc = null;
            if (asked != null && asked.getLocationInformation() && subscriber.attached()) {
                ISDNAddressString vlrNumber = pf.createISDNAddressString(
                        AddressNature.international_number, NumberingPlan.ISDN, "251911000001");
                // CGI 636-01, LAC 100, the cell the subscriber is served by (TS 29.002 17.7.1).
                CellGlobalIdOrServiceAreaIdOrLAI lai = pf.createCellGlobalIdOrServiceAreaIdOrLAI(
                        pf.createCellGlobalIdOrServiceAreaIdFixedLength(636, 1, 100,
                                state.cellId(subscriber.msisdn())));
                loc = pf.createLocationInformation(1, null, vlrNumber, null,
                        lai, null, null, null, null, false, false, null, null);
            }
            SubscriberState subState = asked != null && asked.getSubscriberState()
                    // netDetNotReachable carries a NotReachableReason (TS 29.002 clause 17.7.1).
                    ? (subscriber.attached()
                            ? pf.createSubscriberState(SubscriberStateChoice.assumedIdle, null)
                            : pf.createSubscriberState(SubscriberStateChoice.netDetNotReachable,
                                    org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation
                                            .NotReachableReason.imsiDetached))
                    : null;
            // IMEI (TS 29.002 Rel-5 CR 408): what the VLR holds for the handset.
            var imei = asked != null && asked.getImei() && subscriber.attached()
                    ? pf.createIMEI(state.imei(subscriber.msisdn())) : null;
            SubscriberInfo info = pf.createSubscriberInfo(loc, subState, null, null, null, imei,
                    null, null, null, null, null, null, null, null, null, null, null);
            dialog.addAnyTimeInterrogationResponse(invokeId, info, null);
            dialog.close(false);
            log.add(new MessageLog.Entry(Instant.now(), "OUT", "anyTimeInterrogation",
                    dialog.getLocalDialogId(), "ReturnResultLast",
                    (subscriber.attached() ? "attached" : "detached") + (imei != null ? " +imei" : "")));
        } catch (MAPException e) {
            LOG.warn("[hlr-sim] failed answering anyTimeInterrogation", e);
        }
    }

    // ---- inbound ATSI — forwarding services ----------------------------------

    /**
     * MAP-ANY-TIME-SUBSCRIPTION-INTERROGATION (TS 29.002 clause 8.11.3): the gsmSCF asks for one
     * supplementary service (requestedSS-Info); the answer carries its Ext-ForwFeature with the
     * Ext-SS-Status bits (clause 17.7.1): P (provisioned) always, R and A when it is active.
     */
    @Override
    public void onAnyTimeSubscriptionInterrogationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeSubscriptionInterrogationRequest req) {
        MAPDialogMobility dialog = req.getMAPDialog();
        long invokeId = req.getInvokeId();
        String gsmScf = req.getGsmScfAddress() == null ? "" : req.getGsmScfAddress().getAddress();
        try {
            if (!allowedGsmScf.contains(gsmScf)) {
                dialog.sendErrorComponent(invokeId, mapProvider.getMAPErrorMessageFactory()
                        .createMAPErrorMessageExtensionContainer(60L, null));   // ATSI-NotAllowed (60)
                dialog.close(false);
                log.add(new MessageLog.Entry(Instant.now(), "IN", "anyTimeSubscriptionInterrogation",
                        dialog.getLocalDialogId(), "ERROR atsiNotAllowed", "gsmSCF not allow-listed"));
                return;
            }
            String msisdn = req.getSubscriberIdentity() != null && req.getSubscriberIdentity().getMSISDN() != null
                    ? req.getSubscriberIdentity().getMSISDN().getAddress() : null;
            SimState.Subscriber subscriber = msisdn == null ? null : state.byMsisdn(msisdn).orElse(null);
            var asked = req.getRequestedSubscriptionInfo();
            if (subscriber == null || asked == null || asked.getRequestedSSInfo() == null
                    || asked.getRequestedSSInfo().getSsCode() == null) {
                dialog.sendErrorComponent(invokeId, mapProvider.getMAPErrorMessageFactory()
                        .createMAPErrorMessageUnknownSubscriber(null, null));
                dialog.close(false);
                log.add(new MessageLog.Entry(Instant.now(), "IN", "anyTimeSubscriptionInterrogation",
                        dialog.getLocalDialogId(), "ERROR unknownSubscriber", "no such number or no SS asked"));
                return;
            }
            int ssCode = asked.getRequestedSSInfo().getSsCode().getData();
            boolean active = state.forwardingActive(subscriber.msisdn(), ssCode);
            var pf = mapProvider.getMAPParameterFactory();
            var status = pf.createExtSSStatus(false, true, active, active);   // Q, P, R, A
            var to = active ? pf.createISDNAddressString(AddressNature.international_number,
                    NumberingPlan.ISDN, "251900000000") : null;
            var feature = pf.createExtForwFeature(null, status, to, null, null, null, null, null);
            java.util.ArrayList<org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.ExtForwFeature>
                    list = new java.util.ArrayList<>();
            list.add(feature);
            dialog.addAnyTimeSubscriptionInterrogationResponse(invokeId,
                    pf.createCallForwardingData(list, false, null), null, null, null, null, null, null,
                    null, null, null, null, null, null, null, null, null);
            dialog.close(false);
            log.add(new MessageLog.Entry(Instant.now(), "OUT", "anyTimeSubscriptionInterrogation",
                    dialog.getLocalDialogId(), "ReturnResultLast",
                    String.format("ss=0x%02X %s", ssCode, active ? "active" : "inactive")));
        } catch (MAPException e) {
            LOG.warn("[hlr-sim] failed answering anyTimeSubscriptionInterrogation", e);
        }
    }

    // ---- MAPServiceListener component hooks ---------------------------------

    @Override
    public void onErrorComponent(MAPDialog dialog, Long invokeId, MAPErrorMessage error) {
        LOG.warn("[hlr-sim] unexpected error component dialog={} invoke={} err={}",
                dialog.getLocalDialogId(), invokeId, error);
    }

    @Override
    public void onRejectComponent(MAPDialog dialog, Long invokeId, Problem problem, boolean local) {
        LOG.warn("[hlr-sim] unexpected reject component dialog={} invoke={} problem={}",
                dialog.getLocalDialogId(), invokeId, problem);
    }

    @Override
    public void onInvokeTimeout(MAPDialog dialog, Long invokeId) {
        LOG.warn("[hlr-sim] invoke timeout dialog={} invoke={}", dialog.getLocalDialogId(), invokeId);
    }

    @Override
    public void onMAPMessage(org.restcomm.protocols.ss7.map.api.MAPMessage message) {
        // generic hook
    }

    // ---- MAPDialogListener — logging only ------------------------------------

    @Override public void onDialogDelimiter(MAPDialog d) {}
    @Override public void onDialogAccept(MAPDialog d, MAPExtensionContainer ext) {}
    @Override public void onDialogClose(MAPDialog d) {}
    @Override public void onDialogNotice(MAPDialog d, MAPNoticeProblemDiagnostic diag) {}

    @Override
    public void onDialogRequest(MAPDialog d, org.restcomm.protocols.ss7.map.api.primitives.AddressString dest,
                                org.restcomm.protocols.ss7.map.api.primitives.AddressString orig,
                                MAPExtensionContainer ext) {
        LOG.info("[hlr-sim] inbound dialog id={} dest={} orig={}", d.getLocalDialogId(), dest, orig);
    }

    @Override
    public void onDialogRequestEricsson(MAPDialog d, org.restcomm.protocols.ss7.map.api.primitives.AddressString dest,
                                        org.restcomm.protocols.ss7.map.api.primitives.AddressString orig,
                                        org.restcomm.protocols.ss7.map.api.primitives.AddressString imsi,
                                        org.restcomm.protocols.ss7.map.api.primitives.AddressString vlrNo) {
        LOG.info("[hlr-sim] inbound Ericsson dialog id={}", d.getLocalDialogId());
    }

    @Override
    public void onDialogReject(MAPDialog d, MAPRefuseReason reason, ApplicationContextName acn,
                               MAPExtensionContainer ext) {
        LOG.warn("[hlr-sim] dialog reject id={} reason={}", d.getLocalDialogId(), reason);
    }

    @Override
    public void onDialogUserAbort(MAPDialog d, MAPUserAbortChoice choice, MAPExtensionContainer ext) {
        LOG.info("[hlr-sim] dialog user abort id={}", d.getLocalDialogId());
    }

    @Override
    public void onDialogProviderAbort(MAPDialog d,
                                      org.restcomm.protocols.ss7.map.api.dialog.MAPAbortProviderReason reason,
                                      org.restcomm.protocols.ss7.map.api.dialog.MAPAbortSource source,
                                      MAPExtensionContainer ext) {
        LOG.warn("[hlr-sim] dialog provider abort id={} reason={}", d.getLocalDialogId(), reason);
    }

    @Override
    public void onDialogTimeout(MAPDialog d) {
        LOG.warn("[hlr-sim] dialog timeout id={}", d.getLocalDialogId());
    }

    @Override
    public void onDialogRelease(MAPDialog d) {
        LOG.debug("[hlr-sim] dialog released id={}", d.getLocalDialogId());
    }

    // ---- unused MAPServiceMobilityListener callbacks -------------------------

    @Override public void onUpdateLocationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateLocationRequest r) {}
    @Override public void onUpdateLocationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateLocationResponse r) {}
    @Override public void onCancelLocationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.CancelLocationRequest r) {}
    @Override public void onCancelLocationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.CancelLocationResponse r) {}
    @Override public void onSendIdentificationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.SendIdentificationRequest r) {}
    @Override public void onSendIdentificationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.SendIdentificationResponse r) {}
    @Override public void onUpdateGprsLocationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateGprsLocationRequest r) {}
    @Override public void onUpdateGprsLocationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.UpdateGprsLocationResponse r) {}
    @Override public void onPurgeMSRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.PurgeMSRequest r) {}
    @Override public void onPurgeMSResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.locationManagement.PurgeMSResponse r) {}
    @Override public void onSendAuthenticationInfoResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.authentication.SendAuthenticationInfoResponse r) {}
    @Override public void onAuthenticationFailureReportRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationFailureReportRequest r) {}
    @Override public void onAuthenticationFailureReportResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationFailureReportResponse r) {}

    @Override public void onResetRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.ResetRequest r) {}
    @Override public void onForwardCheckSSIndicationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.ForwardCheckSSIndicationRequest r) {}
    @Override public void onRestoreDataRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.RestoreDataRequest r) {}
    @Override public void onRestoreDataResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.faultRecovery.RestoreDataResponse r) {}
    @Override public void onAnyTimeInterrogationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeInterrogationResponse r) {}
    @Override public void onAnyTimeSubscriptionInterrogationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeSubscriptionInterrogationResponse r) {}
    @Override public void onAnyTimeModificationRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeModificationRequest r) {}
    @Override public void onAnyTimeModificationResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.AnyTimeModificationResponse r) {}
    @Override public void onProvideSubscriberInfoResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.ProvideSubscriberInfoResponse r) {}
    @Override public void onInsertSubscriberDataRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.InsertSubscriberDataRequest r) {}
    @Override public void onInsertSubscriberDataResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.InsertSubscriberDataResponse r) {}
    @Override public void onDeleteSubscriberDataRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.DeleteSubscriberDataRequest r) {}
    @Override public void onDeleteSubscriberDataResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.DeleteSubscriberDataResponse r) {}
    @Override public void onCheckImeiRequest(
            org.restcomm.protocols.ss7.map.api.service.mobility.imei.CheckImeiRequest r) {}
    @Override public void onCheckImeiResponse(
            org.restcomm.protocols.ss7.map.api.service.mobility.imei.CheckImeiResponse r) {}
    @Override public void onActivateTraceModeRequest_Mobility(
            org.restcomm.protocols.ss7.map.api.service.mobility.oam.ActivateTraceModeRequest_Mobility r) {}
    @Override public void onActivateTraceModeResponse_Mobility(
            org.restcomm.protocols.ss7.map.api.service.mobility.oam.ActivateTraceModeResponse_Mobility r) {}
}
