/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import et.restlink.sas.fsm.SasTimeouts;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.VerificationEvidence;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.restcomm.protocols.ss7.map.MAPParameterFactoryImpl;
import org.restcomm.protocols.ss7.map.api.MAPApplicationContext;
import org.restcomm.protocols.ss7.map.api.MAPApplicationContextName;
import org.restcomm.protocols.ss7.map.api.MAPProvider;
import org.restcomm.protocols.ss7.map.api.primitives.ISDNAddressString;
import org.restcomm.protocols.ss7.map.api.primitives.SubscriberIdentity;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPDialogMobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPServiceMobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.RequestedInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.RequestedSubscriptionInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation.SubscriberStateChoice;
import org.restcomm.protocols.ss7.map.api.service.mobility.subscriberManagement.ExtForwFeature;
import org.restcomm.protocols.ss7.map.errors.MAPErrorMessageFactoryImpl;
import org.restcomm.protocols.ss7.map.service.mobility.subscriberInformation.AnyTimeInterrogationResponseImpl;
import org.restcomm.protocols.ss7.map.service.mobility.subscriberInformation.AnyTimeSubscriptionInterrogationResponseImpl;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verify path of the MAP backend after the owner decision of 2026-12-10: one
 * MAP-ANY-TIME-INTERROGATION to the own HLR (3GPP TS 29.002 clause 8.11.1, operation 71,
 * anyTimeInfoEnquiryContext-v3) carrying the configured gsmSCF-Address; no PSI to the HLR
 * (clause 8.11.2.1: PSI asks the VLR and is sent by the HLR) and no SAI. Call forwarding
 * is one ANY-TIME-SUBSCRIPTION-INTERROGATION (clause 8.11.3, operation 62) per SS-Code
 * (clause 17.7.5), and the A bit of Ext-SS-Status (clause 17.7.1) says active.
 */
class Jss7MapVerifierAtiTest {

    private static final String MSISDN = "+251911111111";
    private static final String GSMSCF = "251911999990";
    /** 14 digits TAC+SNR, then SVN 01 (TS 29.002 clause 17.7.8: IMEI and SVN in 8 octets). */
    private static final String IMEISV = "3520990017614801";

    private final MAPParameterFactoryImpl pf = new MAPParameterFactoryImpl();
    private final MAPErrorMessageFactoryImpl ef = new MAPErrorMessageFactoryImpl();
    private final AtomicLong ids = new AtomicLong(100);

    /** One opened dialog: its id, application context and what was put into it. */
    static final class Opened {
        long id;
        MAPApplicationContext ctx;
        final List<String> calls = new ArrayList<>();
        final List<Object[]> args = new ArrayList<>();
        int aborts;
        MAPDialogMobility dialog;
    }

    private final List<Opened> opened = new ArrayList<>();
    private Jss7MapVerifierBackend backend;

    @BeforeEach
    void setUp() throws Exception {
        backend = newBackend(GSMSCF);
    }

    private Jss7MapVerifierBackend newBackend(String gsmScf) throws Exception {
        MAPServiceMobility service = proxy(MAPServiceMobility.class, (m, args) -> {
            if ("createNewDialog".equals(m)) {
                Opened o = new Opened();
                o.id = ids.incrementAndGet();
                o.ctx = (MAPApplicationContext) args[0];
                o.dialog = proxy(MAPDialogMobility.class, (dm, da) -> {
                    switch (dm) {
                        case "getLocalDialogId" -> {
                            return o.id;
                        }
                        case "abort" -> o.aborts++;
                        default -> {
                            o.calls.add(dm);
                            o.args.add(da);
                        }
                    }
                    return null;
                });
                opened.add(o);
                return o.dialog;
            }
            return null;
        });
        MAPProvider provider = proxy(MAPProvider.class, (m, args) -> switch (m) {
            case "getMAPServiceMobility" -> service;
            case "getMAPParameterFactory" -> pf;
            default -> null;
        });
        Jss7MapVerifierBackend b = new Jss7MapVerifierBackend(Path.of("unused.json"),
                "251900000001", "251900000002", gsmScf);
        set(b, "mapProvider", provider);
        set(b, "started", true);
        return b;
    }

    // ---- verify: ATI only ---------------------------------------------------------

    @Test
    void verifySendsOneAtiWithTheGsmScfAddressAndNoPsiOrSai() throws Exception {
        CompletableFuture<VerificationEvidence> out = backend.verify(MSISDN, "655010000000001",
                AccessTech.GS_2G3G, System.currentTimeMillis());
        assertEquals(1, opened.size(), "one dialog per stage: exactly one ATI, no SAI");
        Opened ati = opened.get(0);
        assertEquals(MAPApplicationContextName.anyTimeEnquiryContext, ati.ctx.getApplicationContextName());
        assertEquals(3, ati.ctx.getApplicationContextVersion().getVersion(), "anyTimeInfoEnquiryContext-v3");
        assertTrue(ati.calls.contains("addAnyTimeInterrogationRequest"), ati.calls.toString());
        assertFalse(ati.calls.contains("addProvideSubscriberInfoRequest"), "never PSI to the HLR");
        assertFalse(ati.calls.contains("addSendAuthenticationInfoRequest"), "never SAI on the verify path");
        Object[] a = ati.args.get(ati.calls.indexOf("addAnyTimeInterrogationRequest"));
        SubscriberIdentity who = (SubscriberIdentity) a[0];
        assertEquals("251911111111", who.getMSISDN().getAddress(), "ATI asks by MSISDN");
        RequestedInfo ri = (RequestedInfo) a[1];
        assertTrue(ri.getLocationInformation() && ri.getSubscriberState() && ri.getImei());
        assertFalse(ri.getCurrentLocation(), "no paging");
        assertEquals(GSMSCF, ((ISDNAddressString) a[2]).getAddress(), "gsmSCF-Address the HLR screens on");

        backend.onAnyTimeInterrogationResponse(atiAnswer(ati, SubscriberStateChoice.assumedIdle, null));
        VerificationEvidence ev = out.get(1, TimeUnit.SECONDS);
        assertFalse(ev.failed());
        assertTrue(ev.reachable());
        assertTrue(ev.locationPlausible());
        assertFalse(ev.notSimSwapped(), "ATI says nothing about a SIM change");
        assertEquals("MAP:ATI", ev.protocol());
        assertNotNull(ev.location());
        assertEquals("636", ev.location().mcc());
    }

    @Test
    void withoutAGsmScfAddressNothingIsSentAndVerifyFailsClosed() throws Exception {
        Jss7MapVerifierBackend unconfigured = newBackend(null);
        VerificationEvidence ev = unconfigured.verify(MSISDN, null, AccessTech.GS_2G3G, 0L)
                .get(1, TimeUnit.SECONDS);
        assertTrue(ev.failed());
        assertEquals(FallbackReason.VERIFY_ERROR, ev.failure());
        assertTrue(opened.isEmpty(), "no ATI without the gsmSCF-Address the HLR allow-lists");
        assertFalse(newBackend("not a number").gsmScfConfigured());
    }

    @Test
    void atiNotAllowedIsADistinctFailClosedReason() throws Exception {
        CompletableFuture<VerificationEvidence> out = backend.verify(MSISDN, null, AccessTech.GS_2G3G, 0L);
        // TS 29.002 clause 17.6.6: ati-NotAllowed is local error 49.
        backend.onErrorComponent(opened.get(0).dialog, 1L, ef.createMAPErrorMessageParameterless(49L));
        VerificationEvidence ev = out.get(1, TimeUnit.SECONDS);
        assertTrue(ev.failed());
        assertEquals("MAP:ATI-REFUSED:ATI_NOT_ALLOWED", ev.protocol());
        assertEquals(MapUserError.ATI_NOT_ALLOWED, MapUserError.fromProtocol(ev.protocol()).orElseThrow());
    }

    @Test
    void unknownSubscriberIsReportedAsSuch() throws Exception {
        CompletableFuture<AtiResult> out = backend.interrogate(MSISDN);
        backend.onErrorComponent(opened.get(0).dialog, 1L, ef.createMAPErrorMessageUnknownSubscriber(null, null));
        AtiResult r = out.get(1, TimeUnit.SECONDS);
        assertEquals(MapOutcome.REFUSED, r.outcome());
        assertEquals(MapUserError.UNKNOWN_SUBSCRIBER, r.error());
    }

    @Test
    void notReachableStateIsAnAnswerButNotReachable() throws Exception {
        CompletableFuture<AtiResult> out = backend.interrogate(MSISDN);
        backend.onAnyTimeInterrogationResponse(atiAnswer(opened.get(0), SubscriberStateChoice.netDetNotReachable, null));
        AtiResult r = out.get(1, TimeUnit.SECONDS);
        assertTrue(r.answered());
        assertFalse(r.reachable());
    }

    @Test
    void anImeiGoesToTheObserverAsTacAndSerialOnly() throws Exception {
        List<String[]> seen = new ArrayList<>();
        backend.setImeiObserver((msisdn, imei) -> seen.add(new String[] {msisdn, imei}));
        CompletableFuture<AtiResult> out = backend.interrogate(MSISDN);
        backend.onAnyTimeInterrogationResponse(atiAnswer(opened.get(0), SubscriberStateChoice.assumedIdle, IMEISV));
        AtiResult r = out.get(1, TimeUnit.SECONDS);
        assertTrue(r.imeiReported());
        assertEquals(1, seen.size());
        assertEquals(MSISDN, seen.get(0)[0]);
        assertEquals("35209900176148", seen.get(0)[1], "first 14 digits; the SVN is not kept");
    }

    @Test
    void anAnswerWithoutImeiReportsNone() throws Exception {
        List<String> seen = new ArrayList<>();
        backend.setImeiObserver((msisdn, imei) -> seen.add(imei));
        CompletableFuture<AtiResult> out = backend.interrogate(MSISDN);
        backend.onAnyTimeInterrogationResponse(atiAnswer(opened.get(0), SubscriberStateChoice.assumedIdle, null));
        assertFalse(out.get(1, TimeUnit.SECONDS).imeiReported());
        assertTrue(seen.isEmpty());
    }

    @Test
    void anUnansweredAtiTimesOutAndTheDialogIsAborted() throws Exception {
        CompletableFuture<AtiResult> out = backend.interrogate(MSISDN);
        AtiResult r = out.get(SasTimeouts.MAP_MS + 2_000L, TimeUnit.MILLISECONDS);
        assertEquals(MapOutcome.TIMEOUT, r.outcome());
        assertEquals(1, opened.get(0).aborts, "no dialog leak");
        assertTrue(pending("atiPending").isEmpty());
    }

    @Test
    void aProviderAbortEndsTheAtiAtOnce() throws Exception {
        CompletableFuture<AtiResult> out = backend.interrogate(MSISDN);
        backend.onDialogProviderAbort(opened.get(0).dialog, null, null, null);
        assertEquals(MapOutcome.FAILED, out.get(200, TimeUnit.MILLISECONDS).outcome());
    }

    // ---- call forwarding: ATSI per SS-Code ------------------------------------------

    @Test
    void forwardingAsksOneAtsiPerServiceAndReadsTheABit() throws Exception {
        CompletableFuture<ForwardingResult> out = backend.forwarding(MSISDN);
        assertEquals(4, opened.size(), "one dialog per forwarding SS-Code");
        Map<Integer, Opened> bySs = new java.util.HashMap<>();
        for (Opened o : opened) {
            assertEquals(MapApplicationContexts.ATSI, o.ctx.getApplicationContextName());
            Object[] a = o.args.get(o.calls.indexOf("addAnyTimeSubscriptionInterrogationRequest"));
            RequestedSubscriptionInfo rsi = (RequestedSubscriptionInfo) a[1];
            bySs.put(rsi.getRequestedSSInfo().getSsCode().getData(), o);
            assertEquals(GSMSCF, ((ISDNAddressString) a[2]).getAddress());
        }
        assertEquals(java.util.Set.of(0x21, 0x29, 0x2A, 0x2B), bySs.keySet());
        // CFU registered + active; CFB registered, not active; CFNRy: no data; CFNRc: ss-NotAvailable.
        backend.onAnyTimeSubscriptionInterrogationResponse(atsiAnswer(bySs.get(0x21), true));
        backend.onAnyTimeSubscriptionInterrogationResponse(atsiAnswer(bySs.get(0x29), false));
        backend.onAnyTimeSubscriptionInterrogationResponse(atsiAnswer(bySs.get(0x2A), null));
        backend.onErrorComponent(bySs.get(0x2B).dialog, 1L, ef.createMAPErrorMessageParameterless(18L));
        ForwardingResult r = out.get(1, TimeUnit.SECONDS);
        assertEquals(MapOutcome.ANSWERED, r.outcome());
        Map<ForwardingType, Boolean> expected = new EnumMap<>(ForwardingType.class);
        expected.put(ForwardingType.UNCONDITIONAL, true);
        expected.put(ForwardingType.BUSY, false);
        assertEquals(expected, r.reported(), "only the services the HLR reported");
    }

    @Test
    void atsiNotAllowedRefusesTheWholeAnswer() throws Exception {
        CompletableFuture<ForwardingResult> out = backend.forwarding(MSISDN);
        backend.onErrorComponent(opened.get(0).dialog, 1L, ef.createMAPErrorMessageParameterless(60L));
        for (Opened o : opened.subList(1, 4)) {
            backend.onAnyTimeSubscriptionInterrogationResponse(atsiAnswer(o, true));
        }
        ForwardingResult r = out.get(1, TimeUnit.SECONDS);
        assertEquals(MapOutcome.REFUSED, r.outcome());
        assertEquals(MapUserError.ATSI_NOT_ALLOWED, r.error());
        assertTrue(r.reported().isEmpty());
    }

    @Test
    void anUnansweredServiceTimesTheWholeAnswerOutAndAbortsWhatIsOpen() throws Exception {
        CompletableFuture<ForwardingResult> out = backend.forwarding(MSISDN);
        for (Opened o : opened.subList(0, 3)) {
            backend.onAnyTimeSubscriptionInterrogationResponse(atsiAnswer(o, true));
        }
        ForwardingResult r = out.get(SasTimeouts.MAP_MS + 2_000L, TimeUnit.MILLISECONDS);
        assertEquals(MapOutcome.TIMEOUT, r.outcome());
        assertEquals(1, opened.get(3).aborts, "the dialog still open is aborted");
        assertTrue(pending("atsiPending").isEmpty());
    }

    @Test
    void noForwardingQuestionWithoutAGsmScfAddress() throws Exception {
        Jss7MapVerifierBackend unconfigured = newBackend("");
        assertEquals(MapOutcome.FAILED, unconfigured.forwarding(MSISDN).get(1, TimeUnit.SECONDS).outcome());
        assertTrue(opened.isEmpty());
    }

    // ---- helpers --------------------------------------------------------------------

    /** The ATSI application context name, kept apart so the assertion reads plainly. */
    static final class MapApplicationContexts {
        static final MAPApplicationContextName ATSI = MAPApplicationContextName.anyTimeInfoHandlingContext;
    }

    private AnyTimeInterrogationResponseImpl atiAnswer(Opened o, SubscriberStateChoice state, String imei)
            throws Exception {
        var lai = pf.createCellGlobalIdOrServiceAreaIdOrLAI(pf.createLAIFixedLength(636, 1, 100));
        var loc = pf.createLocationInformation(1, null, null, null, lai, null, null, null, null,
                false, false, null, null);
        SubscriberInfo info = pf.createSubscriberInfo(loc, pf.createSubscriberState(state,
                        state == SubscriberStateChoice.netDetNotReachable
                                ? org.restcomm.protocols.ss7.map.api.service.mobility.subscriberInformation
                                .NotReachableReason.imsiDetached : null),
                null, null, null, imei == null ? null : pf.createIMEI(imei), null, null, null, null,
                null, null, null, null, null, null, null);
        AnyTimeInterrogationResponseImpl resp = new AnyTimeInterrogationResponseImpl(info, null);
        resp.setMAPDialog(o.dialog);
        return resp;
    }

    /** @param active null = no CallForwardingData at all */
    private AnyTimeSubscriptionInterrogationResponseImpl atsiAnswer(Opened o, Boolean active) {
        var data = active == null ? null : pf.createCallForwardingData(new ArrayList<>(List.<ExtForwFeature>of(
                pf.createExtForwFeature(null, pf.createExtSSStatus(false, true, true, active),
                        null, null, null, null, null, null))), false, null);
        AnyTimeSubscriptionInterrogationResponseImpl resp = new AnyTimeSubscriptionInterrogationResponseImpl(
                data, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null);
        resp.setMAPDialog(o.dialog);
        return resp;
    }

    @SuppressWarnings("unchecked")
    private Map<Long, ?> pending(String field) throws Exception {
        Field f = Jss7MapVerifierBackend.class.getDeclaredField(field);
        f.setAccessible(true);
        return (Map<Long, ?>) f.get(backend);
    }

    private static void set(Object target, String field, Object value) throws Exception {
        Field f = Jss7MapVerifierBackend.class.getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }

    @FunctionalInterface
    interface Handler {
        Object handle(String method, Object[] args) throws Exception;
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Handler h) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (p, m, args) -> {
                    if (m.getDeclaringClass() == Object.class) {
                        return switch (m.getName()) {
                            case "hashCode" -> System.identityHashCode(p);
                            case "equals" -> p == args[0];
                            default -> type.getSimpleName();
                        };
                    }
                    Object r = h.handle(m.getName(), args == null ? new Object[0] : args);
                    if (r == null && m.getReturnType() == long.class) {
                        return 0L;
                    }
                    if (r == null && m.getReturnType() == boolean.class) {
                        return false;
                    }
                    return r;
                });
    }
}
