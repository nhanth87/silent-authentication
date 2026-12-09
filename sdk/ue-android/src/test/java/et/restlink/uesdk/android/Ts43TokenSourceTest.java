/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: Ts43TokenSource against a stub GSMA TS.43 entitlement server — EAP-AKA
 * over the relay with the session cookie, resynchronisation, AcquireTemporaryToken,
 * every "no token" answer and every failure, and what may never leak.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Ts43TokenSourceTest {

    static final String IMSI = "655010000000001";
    static final String NAI = "0" + IMSI + "@nai.epc.mnc001.mcc655.3gppnetwork.org";
    static final String RELAY = "application/vnd.gsma.eap-relay.v1.0+json";
    static final String XML = "text/vnd.wap.connectivity-xml";
    static final byte[] K = MilenageCardTest.hex(MilenageCardTest.TS_35_208[0][0]);
    static final byte[] OPC = MilenageCardTest.hex(MilenageCardTest.TS_35_208[0][5]);
    static final byte[] OTHER_K = MilenageCardTest.hex(MilenageCardTest.TS_35_208[1][0]);
    static final byte[] OTHER_OPC = MilenageCardTest.hex(MilenageCardTest.TS_35_208[1][5]);

    StubEcs ecs;

    @BeforeEach
    void start() throws IOException {
        ecs = new StubEcs();
    }

    @AfterEach
    void stop() {
        ecs.server.stop(0);
    }

    Ts43TokenSource.Builder source(IccAuthenticator card) {
        return Ts43TokenSource.builder(ecs.url(), card).allowInsecureHttpForLab(true)
                .homeNetwork("655", "01").terminalId("356938035643809").appName("bank-app")
                .terminal("RefVendor", "RefModel", "1.0");
    }

    static MilenageCard card() {
        return new MilenageCard(IMSI, K, OPC, 0);
    }

    // ------------------------------------------------------------------ the happy path

    @Test
    void withTheTelephonyCardTheHomeNetworkIsReadFromTheSim() throws IOException {
        // A bank app does not know the subscriber's network in advance: with the Telephony
        // adapter, homeNetwork may be left out and is read from getSimOperator at fetch time.
        TelephonyIccAuthenticatorTest.FakeTelephony tm = new TelephonyIccAuthenticatorTest.FakeTelephony();
        TelephonyIccAuthenticator sim = TelephonyIccAuthenticator.forDefaultSubscription(
                new TelephonyIccAuthenticatorTest.FakeContext(tm));
        Ts43TokenSource source = Ts43TokenSource.builder("https://ecs.example/ts43", sim)
                .terminalId("t").build();                       // no homeNetwork(): no exception
        tm.simOperator = "";
        assertNull(source.fetch(), "no SIM operator: no token, nothing sent");
        tm.simOperator = "65502";                               // a SIM of another network than its IMSI
        tm.imsi = "655010000000001";
        assertNull(source.fetch(), "the IMSI is not of the SIM's home network: no token");
    }

    @Test
    void anyOtherCardStillNeedsTheHomeNetwork() {
        assertThrows(IllegalArgumentException.class, () -> Ts43TokenSource.builder(
                "https://ecs.example/ts43", card()).terminalId("t").build());
    }

    @Test
    void eapAkaThenAcquireTemporaryTokenReturnsTheToken() throws IOException {
        MilenageCard card = card();
        String token = source(card).build().fetch();

        assertEquals(StubEcs.TEMPORARY_TOKEN, token);
        assertEquals(1, card.calls(), "one Challenge, one AUTHENTICATE");
        assertEquals(3, ecs.requests.size(), "GET EAP_ID, POST relay, GET AcquireTemporaryToken");

        Request round1 = ecs.requests.get(0);
        assertEquals("GET", round1.method);
        assertEquals(NAI, round1.query.get("EAP_ID"), "permanent identity 0<IMSI>@realm (RFC 4187 4.1.1.6)");
        assertEquals("ap2014", round1.query.get("app"));
        assertEquals("356938035643809", round1.query.get("terminal_id"));
        assertEquals("12.0", round1.query.get("entitlement_version"));
        assertEquals("bank-app", round1.query.get("app_name"));
        assertEquals(RELAY, round1.header("Accept"));
        assertTrue(round1.header("User-Agent").startsWith("PRD-TS43 "), round1.header("User-Agent"));

        Request round2 = ecs.requests.get(1);
        assertEquals("POST", round2.method);
        assertEquals(RELAY, round2.header("Content-Type"));
        assertEquals("TS43SESSION=" + ecs.lastSession, round2.header("Cookie"), "the session cookie is carried");
        assertTrue(round2.header("Accept").contains(RELAY) && round2.header("Accept").contains(XML));
        assertEquals(1, ecs.challengeResponses, "the stub verified AT_RES and AT_MAC");

        Request acquire = ecs.requests.get(2);
        assertEquals("AcquireTemporaryToken", acquire.query.get("operation"));
        assertEquals("GetPhoneNumber", acquire.query.get("operation_targets"));
        assertEquals(IMSI, acquire.query.get("IMSI"));
        assertEquals(StubEcs.AUTH_TOKEN, acquire.query.get("token"));
        assertNull(acquire.query.get("EAP_ID"), "AcquireTemporaryToken carries no EAP_ID (guide Annex A Step 2)");
        assertEquals(XML, acquire.header("Accept"));
    }

    @Test
    void theAuthTokenIsReusedAndA511StartsAFullAuthenticationAgain() throws IOException {
        MilenageCard card = card();
        Ts43TokenSource source = source(card).build();
        assertEquals(StubEcs.TEMPORARY_TOKEN, source.fetch());
        assertEquals(StubEcs.TEMPORARY_TOKEN, source.fetch());
        assertEquals(1, card.calls(), "second fetch served from the AuthToken (TS.43 2.8.5), no vector");
        assertEquals(4, ecs.requests.size());

        ecs.expireAuthTokens = true;
        assertEquals(StubEcs.TEMPORARY_TOKEN, source.fetch());
        assertEquals(2, card.calls(), "511 on the AuthToken: full EAP-AKA again");
    }

    @Test
    void synchronisationFailureIsAnsweredInTheSameSession() throws IOException {
        MilenageCard ahead = new MilenageCard(IMSI, K, OPC, 1L << 20);
        String token = source(ahead).build().fetch();

        assertEquals(StubEcs.TEMPORARY_TOKEN, token);
        assertEquals(2, ahead.calls(), "first AUTN stale -> AUTS; second AUTN fresh");
        assertEquals(1, ecs.synchronisationFailures);
        assertEquals(1, ecs.challengeResponses);
        assertEquals("TS43SESSION=" + ecs.lastSession, ecs.requests.get(2).header("Cookie"), "same cookie");
    }

    @Test
    void anAkaIdentityRoundIsAnsweredWithThePermanentIdentity() throws IOException {
        ecs.askIdentityFirst = true;
        assertEquals(StubEcs.TEMPORARY_TOKEN, source(card()).build().fetch());
        assertEquals(NAI, ecs.identityAnswered);
    }

    // ------------------------------------------------------------------ "no token": null

    @Test
    void forbiddenIsNoToken() throws IOException {
        ecs.forbidden = true;
        assertNull(source(card()).build().fetch());
    }

    @Test
    void anotherSubscribersCardRejectsAutnAndGetsNoToken() throws IOException {
        MilenageCard stranger = new MilenageCard(IMSI, OTHER_K, OTHER_OPC, 0);
        assertNull(source(stranger).build().fetch());
        assertEquals(1, ecs.authenticationRejects, "EAP-Response/AKA-Authentication-Reject (RFC 4187 9.5)");
        assertEquals(0, ecs.challengeResponses);
    }

    @Test
    void eapFailureInTheRelayIsNoToken() throws IOException {
        ecs.eapFailureInsteadOfChallenge = true;
        assertNull(source(card()).build().fetch());
    }

    @Test
    void anOperationResultOtherThanSuccessIsNoToken() throws IOException {
        ecs.operationResult = "102";
        assertNull(source(card()).build().fetch());
    }

    @Test
    void aSimOfAnotherNetworkIsNoTokenAndNothingIsSent() throws IOException {
        MilenageCard foreign = new MilenageCard("636010000000001", K, OPC, 0);
        assertNull(source(foreign).build().fetch());
        assertNull(source(new MilenageCard(null, K, OPC, 0)).build().fetch(), "no SIM");
        assertEquals(0, ecs.requests.size());
    }

    // ------------------------------------------------------------------ failures: IOException

    @Test
    void malformedRelayJsonIsAnIoException() {
        ecs.malformedRelay = true;
        IOException e = assertThrows(IOException.class, () -> source(card()).build().fetch());
        assertNoSecrets(e.getMessage());
    }

    @Test
    void aChallengeWhoseMacDoesNotVerifyIsRefusedWithoutRes() {
        ecs.tamperChallengeMac = true;
        MilenageCard card = card();
        IOException e = assertThrows(IOException.class, () -> source(card).build().fetch());
        assertTrue(e.getMessage().contains("AT_MAC"), e.getMessage());
        assertEquals(0, ecs.challengeResponses, "no AT_RES left the device");
        assertEquals(1, ecs.clientErrors, "EAP-Response/AKA-Client-Error instead (RFC 4187 9.4, 6.3.1)");
        assertNoSecrets(e.getMessage());
    }

    @Test
    void aDocumentWithoutAuthenticationIsRefused() {
        ecs.documentInsteadOfChallenge = true;
        assertThrows(IOException.class, () -> source(card()).build().fetch());
    }

    @Test
    void serviceUnavailableAndRedirectsAreIoExceptions() {
        ecs.status = 503;
        assertThrows(IOException.class, () -> source(card()).build().fetch());
        ecs.status = 302;
        assertThrows(IOException.class, () -> source(card()).build().fetch());
    }

    @Test
    void aFailingCardIsAnIoExceptionAndTheServerIsTold() {
        IccAuthenticator broken = new IccAuthenticator() {
            @Override
            public String subscriberId() {
                return IMSI;
            }

            @Override
            public AkaResult authenticate(byte[] rand, byte[] autn) throws IOException {
                throw new IOException("card removed");
            }
        };
        IOException e = assertThrows(IOException.class, () -> source(broken).build().fetch());
        assertEquals("card removed", e.getMessage());
        assertEquals(1, ecs.clientErrors);
    }

    // ------------------------------------------------------------------ transport rules

    @Test
    void httpsIsRequiredUnlessTheLabSwitchIsOn() {
        assertThrows(IllegalArgumentException.class, () -> Ts43TokenSource.builder(ecs.url(), card())
                .homeNetwork("655", "01").terminalId("t").build());
        assertThrows(IllegalArgumentException.class, () -> Ts43TokenSource.builder(
                "https://ecs.example/ts43?x=1", card()).homeNetwork("655", "01").terminalId("t").build());
        assertThrows(IllegalArgumentException.class, () -> Ts43TokenSource.builder(
                "https://ecs.example/ts43", card()).terminalId("t").build(), "home network required");
        assertThrows(IllegalArgumentException.class, () -> Ts43TokenSource.builder(
                "https://ecs.example/ts43", card()).homeNetwork("655", "01").build(), "terminal_id required");
        assertThrows(IllegalArgumentException.class, () -> Ts43TokenSource.builder(
                "https://ecs.example/ts43", card()).homeNetwork("65", "01").terminalId("t").build());
        assertNotNull(Ts43TokenSource.builder("https://ecs.example/ts43", card())
                .homeNetwork("655", "01").terminalId("t").build());
    }

    @Test
    void anExplicitRealmReplacesTheDerivedOne() throws IOException {
        source(card()).realm("ecs.operator.example").build().fetch();
        assertEquals("0" + IMSI + "@ecs.operator.example", ecs.requests.get(0).query.get("EAP_ID"));
    }

    @Test
    void nothingSecretInToStringOrMessages() throws IOException {
        Ts43TokenSource source = source(card()).build();
        source.fetch();
        assertNoSecrets(source.toString());
        assertFalse(source.toString().contains("356938035643809"), "no terminal id");
        ecs.operationResult = "1";
        ecs.missingTemporaryToken = true;
        source.forgetAuthToken();
        IOException e = assertThrows(IOException.class, source::fetch);
        assertNoSecrets(e.getMessage());
    }

    void assertNoSecrets(String text) {
        assertNotNull(text);
        for (String secret : ecs.secrets()) {
            assertFalse(text.contains(secret), "leaks a secret: " + text);
        }
        assertFalse(text.contains(IMSI), "leaks the IMSI: " + text);
    }

    // ------------------------------------------------------------------ SilentLogin codes

    @Test
    void silentLoginReasonCodesOfEachOutcome() throws IOException {
        SilentLogin.Backend<Boolean> bank = new SilentLogin.Backend<Boolean>() {
            @Override
            public Boolean withOperatorToken(String operatorToken) {
                return StubEcs.TEMPORARY_TOKEN.equals(operatorToken);
            }

            @Override
            public String startNetworkLogin() {
                throw new AssertionError("SIM_ONLY");
            }

            @Override
            public Boolean completeNetworkLogin(String code, String state) {
                throw new AssertionError("SIM_ONLY");
            }
        };
        SilentLogin.Result<Boolean> ok = SilentLogin.builder(null).mode(SilentLogin.Mode.SIM_ONLY)
                .operatorTokens(source(card()).build()).build().run(bank);
        assertEquals(SilentLogin.Path.SIM_BASED, ok.path());
        assertEquals(Boolean.TRUE, ok.answer());

        ecs.forbidden = true;
        SilentLogin.SilentLoginException none = assertThrows(SilentLogin.SilentLoginException.class,
                () -> SilentLogin.builder(null).mode(SilentLogin.Mode.SIM_ONLY)
                        .operatorTokens(source(card()).build()).build().run(bank));
        assertEquals(SilentLogin.NO_TOKEN, none.simReason());

        ecs.forbidden = false;
        ecs.malformedRelay = true;
        SilentLogin.SilentLoginException failed = assertThrows(SilentLogin.SilentLoginException.class,
                () -> SilentLogin.builder(null).mode(SilentLogin.Mode.SIM_ONLY)
                        .operatorTokens(source(card()).build()).build().run(bank));
        assertEquals(SilentLogin.TOKEN_SOURCE_FAILED, failed.simReason());
    }

    // ------------------------------------------------------------------ key derivation

    @Test
    void prfMatchesThePublishedFips1862Vector() {
        // FIPS 186-2 (change notice 1) Appendix 5 example, as the sas-entitlement reference
        // test records it: XKEY bd029bbe... gives x_0 = 2070b322...a3275116.
        byte[] out = Ts43TokenSource.prf(MilenageCardTest.hex("bd029bbe7f51960bcf9edb2b61f06f0feb5a38b6"), 40);
        assertEquals("2070b3223dba372fde1c0ffc7b2e3b498b2606143c6c18bacb0f6c55babb13788e20d737a3275116",
                MilenageCardTest.hex(out));
    }

    // ============================================================================ the stub

    static final class Request {
        final String method;
        final Map<String, String> query;
        final Map<String, String> headers;
        final String body;

        Request(String method, Map<String, String> query, Map<String, String> headers, String body) {
            this.method = method;
            this.query = query;
            this.headers = headers;
            this.body = body;
        }

        String header(String name) {
            return headers.get(name.toLowerCase());
        }
    }

    /**
     * A TS.43 entitlement server with EAP-AKA as RFC 4187 describes it, a MILENAGE AuC with
     * the lab subscriber's K and OPc, and one AppID. Packets are built here, not with the
     * code under test; only K_aut and the MAC come from it (the packaged sas-ecs, whose
     * codec was written independently, is the oracle of the end-to-end run).
     */
    static final class StubEcs {
        static final String AUTH_TOKEN = "auth-token-0123456789abcdef";
        static final String TEMPORARY_TOKEN = "temporary-token-fedcba9876543210";

        final HttpServer server;
        final List<Request> requests = Collections.synchronizedList(new ArrayList<Request>());
        final MilenageCard auc = new MilenageCard("auc", K, OPC, 0);
        final SecureRandom random = new SecureRandom();

        long sqnHe = 32;
        String lastSession;
        int nextIdentifier = 7;
        byte[] identity;
        byte[] rand;
        byte[] xres;
        byte[] kAut;
        boolean identityAsked;
        final ByteArrayOutputStream transcript = new ByteArrayOutputStream();

        int challengeResponses;
        int synchronisationFailures;
        int authenticationRejects;
        int clientErrors;
        String identityAnswered;
        final List<String> resSeen = new ArrayList<String>();

        boolean forbidden;
        boolean malformedRelay;
        boolean tamperChallengeMac;
        boolean eapFailureInsteadOfChallenge;
        boolean documentInsteadOfChallenge;
        boolean askIdentityFirst;
        boolean expireAuthTokens;
        boolean missingTemporaryToken;
        String operationResult = "1";
        int status;

        StubEcs() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/ts43", this::handle);
            server.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getAddress().getPort() + "/ts43";
        }

        List<String> secrets() {
            List<String> out = new ArrayList<String>(resSeen);
            out.add(AUTH_TOKEN);
            out.add(TEMPORARY_TOKEN);
            if (lastSession != null) {
                out.add(lastSession);
            }
            return out;
        }

        void handle(HttpExchange ex) throws IOException {
            try {
                Map<String, String> headers = new LinkedHashMap<String, String>();
                for (Map.Entry<String, List<String>> h : ex.getRequestHeaders().entrySet()) {
                    headers.put(h.getKey().toLowerCase(), h.getValue().get(0));
                }
                String body = new String(readAll(ex.getRequestBody()), StandardCharsets.UTF_8);
                Request r = new Request(ex.getRequestMethod(), query(ex.getRequestURI().getRawQuery()), headers, body);
                requests.add(r);
                answer(ex, r);
            } catch (RuntimeException e) {
                reply(ex, 500, null, "");
            }
        }

        void answer(HttpExchange ex, Request r) throws IOException {
            if (status != 0) {
                if (status == 302) {
                    ex.getResponseHeaders().add("Location", "http://127.0.0.1:1/elsewhere");
                }
                reply(ex, status, null, "");
                return;
            }
            if ("GET".equals(r.method) && r.query.containsKey("EAP_ID")) {
                if (forbidden) {
                    reply(ex, 403, null, "");
                    return;
                }
                identity = r.query.get("EAP_ID").getBytes(StandardCharsets.UTF_8);
                lastSession = "s" + Math.abs(random.nextLong());
                ex.getResponseHeaders().add("Set-Cookie", "TS43SESSION=" + lastSession + "; Path=/ts43; Max-Age=45; HttpOnly");
                if (malformedRelay) {
                    reply(ex, 200, RELAY, "{\"eap-relay-packet\": 42");
                } else if (eapFailureInsteadOfChallenge) {
                    relay(ex, new byte[] {4, (byte) nextIdentifier, 0, 4});
                } else if (documentInsteadOfChallenge) {
                    reply(ex, 200, XML, document(false));
                } else if (askIdentityFirst) {
                    identityAsked = true;
                    // EAP-Request/AKA-Identity with AT_PERMANENT_ID_REQ (RFC 4187 9.1, 10.2).
                    byte[] request = eap(1, nextIdentifier++, 5, attr(10, new byte[2]));
                    transcript.write(request);
                    relay(ex, request);
                } else {
                    relay(ex, challenge());
                }
                return;
            }
            if ("POST".equals(r.method)) {
                if (!("TS43SESSION=" + lastSession).equals(r.header("Cookie"))) {
                    reply(ex, 400, null, "");
                    return;
                }
                String b64 = r.body.replaceAll("^\\s*\\{\\s*\"eap-relay-packet\"\\s*:\\s*\"([^\"]+)\"\\s*\\}\\s*$", "$1");
                byte[] packet = Base64.getDecoder().decode(b64);
                int subtype = packet[5] & 0xff;
                Map<Integer, byte[]> attrs = attributes(packet);
                switch (subtype) {
                    case 5: // AKA-Identity
                        transcript.write(packet);
                        byte[] value = attrs.get(14);
                        int len = ((value[0] & 0xff) << 8) | (value[1] & 0xff);
                        identityAnswered = new String(value, 2, len, StandardCharsets.UTF_8);
                        identity = identityAnswered.getBytes(StandardCharsets.UTF_8);
                        relay(ex, challenge());
                        return;
                    case 1: { // AKA-Challenge response
                        byte[] mac = Arrays.copyOfRange(attrs.get(11), 2, 18);
                        byte[] zeroed = packet.clone();
                        int at = macOffset(packet);
                        Arrays.fill(zeroed, at + 4, at + 20, (byte) 0);
                        byte[] res = attrs.get(3);
                        int bits = ((res[0] & 0xff) << 8) | (res[1] & 0xff);
                        byte[] got = Arrays.copyOfRange(res, 2, 2 + bits / 8);
                        resSeen.add(MilenageCardTest.hex(got));
                        if (!MessageDigest.isEqual(mac, Ts43TokenSource.mac(kAut, zeroed)) || !Arrays.equals(got, xres)) {
                            reply(ex, 403, null, "");
                            return;
                        }
                        challengeResponses++;
                        reply(ex, 200, XML, document(false));
                        return;
                    }
                    case 4: { // AKA-Synchronization-Failure: resynchronise (TS 33.102 6.3.5)
                        synchronisationFailures++;
                        byte[] auts = attrs.get(4);
                        byte[] akStar = auc.f5star(rand);
                        long sqnMs = 0;
                        for (int i = 0; i < 6; i++) {
                            sqnMs = (sqnMs << 8) | ((auts[i] ^ akStar[i]) & 0xff);
                        }
                        sqnHe = sqnMs + 32;
                        relay(ex, challenge());
                        return;
                    }
                    case 2:
                        authenticationRejects++;
                        reply(ex, 403, null, "");
                        return;
                    case 14:
                        clientErrors++;
                        reply(ex, 403, null, "");
                        return;
                    default:
                        reply(ex, 400, null, "");
                        return;
                }
            }
            if ("GET".equals(r.method) && "AcquireTemporaryToken".equals(r.query.get("operation"))) {
                if (expireAuthTokens || !AUTH_TOKEN.equals(r.query.get("token"))) {
                    expireAuthTokens = false;
                    reply(ex, 511, null, "");
                    return;
                }
                reply(ex, 200, XML, document(true));
                return;
            }
            reply(ex, 400, null, "");
        }

        /** EAP-Request/AKA-Challenge: AT_RAND, AT_AUTN, AT_MAC (RFC 4187 9.3), optional AT_CHECKCODE. */
        byte[] challenge() {
            rand = new byte[16];
            random.nextBytes(rand);
            byte[] autn = MilenageCardTest.autn(auc, rand, sqnHe, new byte[] {(byte) 0x80, 0});
            sqnHe += 32;
            xres = auc.f2(rand);
            kAut = Ts43TokenSource.kAut(identity, auc.f4(rand), auc.f3(rand));
            byte[] checkcode = null;
            if (identityAsked) {
                try {
                    checkcode = MessageDigest.getInstance("SHA-1").digest(transcript.toByteArray());
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            }
            byte[] packet = checkcode == null
                    ? eap(1, nextIdentifier++, 1, attr(1, concat(new byte[2], rand)),
                    attr(2, concat(new byte[2], autn)), attr(11, new byte[18]))
                    : eap(1, nextIdentifier++, 1, attr(1, concat(new byte[2], rand)),
                    attr(2, concat(new byte[2], autn)), attr(134, concat(new byte[2], checkcode)),
                    attr(11, new byte[18]));
            int at = macOffset(packet);
            byte[] mac = Ts43TokenSource.mac(kAut, packet);
            if (tamperChallengeMac) {
                mac[0] ^= 1;
            }
            System.arraycopy(mac, 0, packet, at + 4, 16);
            return packet;
        }

        String document(boolean application) {
            StringBuilder sb = new StringBuilder("<?xml version=\"1.0\"?>\n<wap-provisioningdoc version=\"1.1\">"
                    + "<characteristic type=\"VERS\"><parm name=\"version\" value=\"1\"/>"
                    + "<parm name=\"validity\" value=\"3600\"/></characteristic>"
                    + "<characteristic type=\"TOKEN\"><parm name=\"token\" value=\"" + AUTH_TOKEN + "\"/>"
                    + "<parm name=\"validity\" value=\"3600\"/></characteristic>");
            if (application) {
                sb.append("<characteristic type=\"APPLICATION\"><parm name=\"AppID\" value=\"ap2014\"/>")
                        .append("<parm name=\"OperationResult\" value=\"").append(operationResult).append("\"/>");
                if ("1".equals(operationResult) && !missingTemporaryToken) {
                    sb.append("<parm name=\"TemporaryToken\" value=\"").append(TEMPORARY_TOKEN).append("\"/>")
                            .append("<parm name=\"TemporaryTokenExpiry\" value=\"2026-12-10T10:00:00Z\"/>")
                            .append("<parm name=\"OperationTargets\" value=\"GetPhoneNumber\"/>");
                }
                sb.append("</characteristic>");
            }
            return sb.append("</wap-provisioningdoc>").toString();
        }

        void relay(HttpExchange ex, byte[] packet) throws IOException {
            reply(ex, 200, RELAY, "{\"eap-relay-packet\":\"" + Base64.getEncoder().encodeToString(packet) + "\"}");
        }

        static void reply(HttpExchange ex, int status, String contentType, String body) throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            if (contentType != null) {
                ex.getResponseHeaders().add("Content-Type", contentType);
            }
            ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                OutputStream out = ex.getResponseBody();
                out.write(bytes);
                out.close();
            }
            ex.close();
        }

        static byte[] eap(int code, int id, int subtype, byte[]... attrs) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            int length = 8;
            for (byte[] a : attrs) {
                length += a.length;
            }
            out.write(code);
            out.write(id);
            out.write(length >> 8);
            out.write(length);
            out.write(23);
            out.write(subtype);
            out.write(0);
            out.write(0);
            for (byte[] a : attrs) {
                out.write(a, 0, a.length);
            }
            return out.toByteArray();
        }

        /** RFC 4187 8.1: Type, Length in 4-octet units including the two header octets, value. */
        static byte[] attr(int type, byte[] value) {
            byte[] a = new byte[2 + value.length];
            a[0] = (byte) type;
            a[1] = (byte) (a.length / 4);
            System.arraycopy(value, 0, a, 2, value.length);
            return a;
        }

        static Map<Integer, byte[]> attributes(byte[] packet) {
            Map<Integer, byte[]> out = new LinkedHashMap<Integer, byte[]>();
            int p = 8;
            while (p < packet.length) {
                int len = (packet[p + 1] & 0xff) * 4;
                out.put(packet[p] & 0xff, Arrays.copyOfRange(packet, p + 2, p + len));
                p += len;
            }
            return out;
        }

        static int macOffset(byte[] packet) {
            int p = 8;
            while (p < packet.length) {
                if ((packet[p] & 0xff) == 11) {
                    return p;
                }
                p += (packet[p + 1] & 0xff) * 4;
            }
            throw new IllegalStateException("no AT_MAC");
        }

        static byte[] concat(byte[] a, byte[] b) {
            byte[] r = Arrays.copyOf(a, a.length + b.length);
            System.arraycopy(b, 0, r, a.length, b.length);
            return r;
        }

        static Map<String, String> query(String raw) throws IOException {
            Map<String, String> out = new LinkedHashMap<String, String>();
            if (raw == null) {
                return out;
            }
            for (String pair : raw.split("&")) {
                int eq = pair.indexOf('=');
                out.put(URLDecoder.decode(pair.substring(0, eq), "UTF-8"), URLDecoder.decode(pair.substring(eq + 1), "UTF-8"));
            }
            return out;
        }

        static byte[] readAll(InputStream in) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            for (int n; (n = in.read(buf)) > 0; ) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    @Test
    void theStubsMacIsOverTheWholePacketWithTheMacZeroed() {
        // Guards the stub itself: K_aut of a fixed identity and keys, and a MAC that changes
        // with every octet of the packet.
        byte[] kAut = Ts43TokenSource.kAut(NAI.getBytes(StandardCharsets.UTF_8), new byte[16], new byte[16]);
        assertEquals(16, kAut.length);
        byte[] packet = StubEcs.eap(1, 1, 1, StubEcs.attr(11, new byte[18]));
        byte[] other = packet.clone();
        other[1] = 2;
        assertFalse(Arrays.equals(Ts43TokenSource.mac(kAut, packet), Ts43TokenSource.mac(kAut, other)));
        assertArrayEquals(Ts43TokenSource.mac(kAut, packet), Ts43TokenSource.mac(kAut, packet.clone()));
    }
}
