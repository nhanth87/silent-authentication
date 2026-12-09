/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import et.restlink.sas.fsm.SasTimeouts;
import et.restlink.sas.ras.authvector.AuthVector;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.restcomm.protocols.ss7.map.api.MAPParameterFactory;
import org.restcomm.protocols.ss7.map.api.MAPProvider;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPDialogMobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.MAPServiceMobility;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationQuintuplet;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.AuthenticationSetList;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.QuintupletList;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.ReSynchronisationInfo;
import org.restcomm.protocols.ss7.map.api.service.mobility.authentication.SendAuthenticationInfoResponse;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Entitlement (vector) path of the MAP backend: the quintuplet reaches the caller as the
 * HLR sent it (3GPP TS 29.002 clause 17.7.1, {@code AuthenticationQuintuplet}), a
 * re-synchronisation carries RAND and the 14-octet AUTS ({@code Re-synchronisationInfo},
 * same clause), a MAP error or an unusable answer ends the request at once, and every
 * ending leaves no pending entry and no live dialog behind.
 */
class Jss7MapVerifierVectorPathTest {

    private static final long DIALOG_ID = 42L;
    private static final String IMSI = "655010000000001";

    private static final HexFormat HEX = HexFormat.of();
    // 3GPP TS 35.208 clause 4.3, test set 1: RAND, f2 (XRES), f3 (CK), f4 (IK).
    private static final byte[] RAND = HEX.parseHex("23553cbe9637a89d218ae64dae47bf35");
    private static final byte[] XRES = HEX.parseHex("a54211d5e3ba50bf");
    private static final byte[] CK = HEX.parseHex("b40ba9a3c58b2a05bbf0d987b21bf8cb");
    private static final byte[] IK = HEX.parseHex("f769bcd751044604127672711c6d3441");
    /**
     * (SQN xor AK) || AMF || MAC-A of the same test set (TS 33.102 clause 6.3.2):
     * ff9bb4d0b607 xor aa689c648370, b9b9, 4a9ffac354dfafb3. Nothing in it can be
     * rebuilt from RAND.
     */
    private static final byte[] AUTN = HEX.parseHex("55f328b43577b9b94a9ffac354dfafb3");
    /** 14 lab octets with the size of an AUTS; this class only checks what is carried. */
    private static final byte[] AUTS = HEX.parseHex("ba853f3c123c01cfaf9ec4e871e9");

    private Jss7MapVerifierBackend backend;
    private MAPDialogMobility dialog;
    private final AtomicInteger aborts = new AtomicInteger();
    private final AtomicInteger dialogsOpened = new AtomicInteger();
    /** Arguments of every {@code createReSynchronisationInfo(rand, auts)} call. */
    private final List<byte[][]> resyncInfos = new ArrayList<>();
    /** The re-synchronisation info handed to {@code addSendAuthenticationInfoRequest}, per call. */
    private final List<Object> sentResyncInfo = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        dialog = proxy(MAPDialogMobility.class, (m, args) -> switch (m) {
            case "getLocalDialogId" -> DIALOG_ID;
            case "abort" -> {
                aborts.incrementAndGet();
                yield null;
            }
            case "addSendAuthenticationInfoRequest" -> {
                sentResyncInfo.add(args[4]);
                yield null;
            }
            default -> null;
        });
        MAPServiceMobility service = proxy(MAPServiceMobility.class, (m, args) -> {
            if ("createNewDialog".equals(m)) {
                dialogsOpened.incrementAndGet();
                return dialog;
            }
            return null;
        });
        MAPParameterFactory factory = proxy(MAPParameterFactory.class, (m, args) -> {
            if ("createReSynchronisationInfo".equals(m)) {
                byte[] rand = (byte[]) args[0];
                byte[] auts = (byte[]) args[1];
                resyncInfos.add(new byte[][] {rand, auts});
                return proxy(ReSynchronisationInfo.class,
                        (g, a) -> "getRand".equals(g) ? rand : "getAuts".equals(g) ? auts : null);
            }
            return null;
        });
        MAPProvider provider = proxy(MAPProvider.class, (m, args) -> switch (m) {
            case "getMAPServiceMobility" -> service;
            case "getMAPParameterFactory" -> factory;
            default -> null;
        });
        backend = new Jss7MapVerifierBackend(Path.of("unused.json"), "251900000001", "251900000002");
        set("mapProvider", provider);
        set("started", true);
    }

    @Test
    void returnErrorEndsTheVectorRequestImmediately() {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        long t0 = System.nanoTime();
        backend.onErrorComponent(dialog, 1L, null);
        ExecutionException e = assertThrows(ExecutionException.class,
                () -> out.get(200, TimeUnit.MILLISECONDS));
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < SasTimeouts.MAP_MS / 2,
                "must not wait for the MAP budget");
        assertTrue(pending().isEmpty(), "no pending entry after returnError");
        assertEquals(0, aborts.get(), "the HLR already ended the dialog; nothing to abort");
    }

    @Test
    void providerAbortAlsoEndsTheVectorRequest() {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onDialogProviderAbort(dialog, null, null, null);
        assertTrue(out.isCompletedExceptionally());
        assertTrue(pending().isEmpty());
    }

    @Test
    void budgetExpiryAbortsTheDialogAndClearsTheEntry() {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        ExecutionException e = assertThrows(ExecutionException.class,
                () -> out.get(SasTimeouts.MAP_MS + 2_000L, TimeUnit.MILLISECONDS));
        assertInstanceOf(TimeoutException.class, e.getCause());
        assertTrue(pending().isEmpty(), "timed-out entry must not leak");
        assertEquals(1, aborts.get(), "timed-out dialog is aborted (no TCAP leak)");
    }

    // ---- the quintuplet as the HLR sent it (TS 29.002 clause 17.7.1) -------------------

    @Test
    void theAutnOfTheQuintupletReachesTheCallerUnchanged() throws Exception {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onSendAuthenticationInfoResponse(saiResponse(quintuplet(RAND, XRES, CK, IK, AUTN)));
        AuthVector vector = out.get(200, TimeUnit.MILLISECONDS);
        assertArrayEquals(AUTN, vector.autn(), "AUTN is the HLR's, never rebuilt from RAND");
        assertArrayEquals(RAND, vector.rand());
        assertArrayEquals(XRES, vector.xres());
        assertArrayEquals(CK, vector.ck());
        assertArrayEquals(IK, vector.ik());
        assertEquals(AuthVector.EAP_AKA, vector.scheme());
        assertTrue(pending().isEmpty());
    }

    @Test
    void aQuintupletWithoutAutnIsRefused() {
        assertRefused(quintuplet(RAND, XRES, CK, IK, null));
    }

    @Test
    void aQuintupletWhoseAutnIsNot16OctetsIsRefused() {
        assertRefused(quintuplet(RAND, XRES, CK, IK, Arrays.copyOf(AUTN, 15)));
        assertRefused(quintuplet(RAND, XRES, CK, IK, Arrays.copyOf(AUTN, 17)));
    }

    @Test
    void aQuintupletWithoutSixteenOctetKeysIsRefused() {
        assertRefused(quintuplet(RAND, XRES, null, IK, AUTN));
        assertRefused(quintuplet(RAND, XRES, CK, Arrays.copyOf(IK, 8), AUTN));
    }

    @Test
    void xresIsFourToSixteenOctets() throws Exception {
        // TS 29.002 clause 17.7.1: XRES ::= OCTET STRING (SIZE (4..16)).
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        byte[] four = Arrays.copyOf(XRES, 4);
        backend.onSendAuthenticationInfoResponse(saiResponse(quintuplet(RAND, four, CK, IK, AUTN)));
        assertArrayEquals(four, out.get(200, TimeUnit.MILLISECONDS).xres());

        assertRefused(quintuplet(RAND, Arrays.copyOf(XRES, 3), CK, IK, AUTN));
        assertRefused(quintuplet(RAND, new byte[17], CK, IK, AUTN));
    }

    @Test
    void anAnswerWithoutAnyQuintupletIsRefusedAtOnce() {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        long t0 = System.nanoTime();
        backend.onSendAuthenticationInfoResponse(saiResponse());
        ExecutionException e = assertThrows(ExecutionException.class,
                () -> out.get(200, TimeUnit.MILLISECONDS));
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < SasTimeouts.MAP_MS / 2,
                "must not wait for the MAP budget");
        assertTrue(pending().isEmpty());
    }

    // ---- re-synchronisation (TS 29.002 clause 17.7.1, Re-synchronisationInfo) ----------

    @Test
    void resyncCarriesTheChallengeRandAndTheFourteenOctetAuts() {
        backend.resync(IMSI, AuthVector.EAP_AKA, RAND, AUTS);
        assertEquals(1, resyncInfos.size());
        assertArrayEquals(RAND, resyncInfos.get(0)[0]);
        assertArrayEquals(AUTS, resyncInfos.get(0)[1]);
        assertEquals(1, sentResyncInfo.size());
        ReSynchronisationInfo sent = (ReSynchronisationInfo) sentResyncInfo.get(0);
        assertArrayEquals(RAND, sent.getRand());
        assertArrayEquals(AUTS, sent.getAuts());
    }

    @Test
    void aFetchCarriesNoResyncInfo() {
        backend.fetch(IMSI, AuthVector.EAP_AKA);
        assertEquals(1, sentResyncInfo.size());
        assertNull(sentResyncInfo.get(0));
        assertTrue(resyncInfos.isEmpty());
    }

    @Test
    void resyncWithAnAutsOrRandOfTheWrongSizeOpensNoDialog() {
        for (byte[][] bad : new byte[][][] {
                {RAND, new byte[16]},                 // the 16-octet AUTS of the old codec
                {RAND, new byte[13]},
                {RAND, null},
                {Arrays.copyOf(AUTS, 8), AUTS},       // "the first 8 octets of AUTS as RAND"
                {null, AUTS}}) {
            CompletableFuture<AuthVector> out = backend.resync(IMSI, AuthVector.EAP_AKA, bad[0], bad[1]);
            ExecutionException e = assertThrows(ExecutionException.class,
                    () -> out.get(200, TimeUnit.MILLISECONDS));
            assertInstanceOf(IllegalArgumentException.class, e.getCause());
        }
        assertEquals(0, dialogsOpened.get(), "nothing reaches the HLR");
        assertTrue(resyncInfos.isEmpty());
        assertTrue(pending().isEmpty());
    }

    private void assertRefused(AuthenticationQuintuplet quintuplet) {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onSendAuthenticationInfoResponse(saiResponse(quintuplet));
        ExecutionException e = assertThrows(ExecutionException.class,
                () -> out.get(200, TimeUnit.MILLISECONDS), "a malformed quintuplet must not become a vector");
        assertInstanceOf(IllegalStateException.class, e.getCause());
        assertTrue(pending().isEmpty());
    }

    private static AuthenticationQuintuplet quintuplet(byte[] rand, byte[] xres, byte[] ck, byte[] ik,
                                                       byte[] autn) {
        return proxy(AuthenticationQuintuplet.class, (m, args) -> switch (m) {
            case "getRand" -> rand;
            case "getXres" -> xres;
            case "getCk" -> ck;
            case "getIk" -> ik;
            case "getAutn" -> autn;
            default -> null;
        });
    }

    private SendAuthenticationInfoResponse saiResponse(AuthenticationQuintuplet... quintuplets) {
        ArrayList<AuthenticationQuintuplet> list = new ArrayList<>(List.of(quintuplets));
        QuintupletList quintupletList = proxy(QuintupletList.class,
                (m, args) -> "getAuthenticationQuintuplets".equals(m) ? list : null);
        AuthenticationSetList sets = proxy(AuthenticationSetList.class,
                (m, args) -> "getQuintupletList".equals(m) ? quintupletList : null);
        return proxy(SendAuthenticationInfoResponse.class, (m, args) -> switch (m) {
            case "getMAPDialog" -> dialog;
            case "getAuthenticationSetList" -> sets;
            default -> null;
        });
    }

    @SuppressWarnings("unchecked")
    private Map<Long, ?> pending() {
        try {
            Field f = Jss7MapVerifierBackend.class.getDeclaredField("vectorPending");
            f.setAccessible(true);
            return (Map<Long, ?>) f.get(backend);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private void set(String name, Object value) throws ReflectiveOperationException {
        Field f = Jss7MapVerifierBackend.class.getDeclaredField(name);
        f.setAccessible(true);
        f.set(backend, value);
    }

    private interface Answer {
        Object answer(String method, Object[] args);
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Answer answer) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (p, m, args) -> switch (m.getName()) {
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == args[0];
                    case "toString" -> type.getSimpleName() + "-stub";
                    default -> answer.answer(m.getName(), args);
                });
    }

    // ---- typed failure cause (REFUSED / UNREACHABLE / INVALID) ------------------------

    private static et.restlink.sas.ras.authvector.AuthVectorFailure failureOf(CompletableFuture<AuthVector> out) {
        ExecutionException e = assertThrows(ExecutionException.class,
                () -> out.get(SasTimeouts.MAP_MS + 2_000L, TimeUnit.MILLISECONDS));
        return et.restlink.sas.ras.authvector.AuthVectorFailure.of(e);
    }

    @Test
    void aMapErrorComponentIsARefusalByTheHlr() {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onErrorComponent(dialog, 1L, null);
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.REFUSED, failureOf(out));
    }

    @Test
    void anAbortedRejectedOrTimedOutDialogIsUnreachable() {
        CompletableFuture<AuthVector> aborted = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onDialogProviderAbort(dialog, null, null, null);
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE, failureOf(aborted));

        CompletableFuture<AuthVector> userAbort = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onDialogUserAbort(dialog, null, null);
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE, failureOf(userAbort));

        CompletableFuture<AuthVector> rejected = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onDialogReject(dialog, null, null, null);
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE, failureOf(rejected));

        CompletableFuture<AuthVector> timedOut = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onDialogTimeout(dialog);
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE, failureOf(timedOut));
    }

    @Test
    void anAnswerWithoutAQuintupletIsARefusal() {
        CompletableFuture<AuthVector> out = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onSendAuthenticationInfoResponse(saiResponse());
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.REFUSED, failureOf(out));
    }

    @Test
    void aMalformedQuintupletIsInvalid() {
        // TS 29.002 clause 17.7.1: AUTN ::= OCTET STRING (SIZE (16)).
        CompletableFuture<AuthVector> shortAutn = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onSendAuthenticationInfoResponse(
                saiResponse(quintuplet(RAND, XRES, CK, IK, Arrays.copyOf(AUTN, 15))));
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.INVALID, failureOf(shortAutn));

        CompletableFuture<AuthVector> shortKey = backend.fetch(IMSI, AuthVector.EAP_AKA);
        backend.onSendAuthenticationInfoResponse(
                saiResponse(quintuplet(RAND, XRES, CK, Arrays.copyOf(IK, 8), AUTN)));
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.INVALID, failureOf(shortKey));
    }

    @Test
    void aStackThatIsNotStartedIsUnreachable() throws Exception {
        set("started", false);
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE,
                failureOf(backend.fetch(IMSI, AuthVector.EAP_AKA)));
    }

    @Test
    void theMapBudgetExpiringIsUnreachable() {
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE,
                failureOf(backend.fetch(IMSI, AuthVector.EAP_AKA)));
    }
}
