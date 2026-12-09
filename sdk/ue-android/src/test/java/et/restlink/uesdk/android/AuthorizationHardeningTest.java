/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: hardening of the device authorization path (audit 2026-12 proposals) —
 * transport downgrade, URL shape, callback matching, issuer, error state,
 * monotonic budget, operator-token switch, duplicate Location, host allow-list.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import android.net.Network;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthorizationHardeningTest {

    private static final String STATE = "st-hard-1";
    private static final String TOKEN = "eyJ.op.token";
    private static final String ISS = "https://sas.example.et";

    private HttpServer server;
    private int port;
    private final List<String> paths = Collections.synchronizedList(new ArrayList<String>());

    /**
     * A "cellular" handle that carries an {@code https://127.0.0.1} URL to the
     * plain-HTTP test server, so a chain can start on https without a TLS
     * server. Every URL actually opened is recorded.
     */
    static final class HttpsAsHttp extends Network {
        final List<String> opened = Collections.synchronizedList(new ArrayList<String>());

        @Override
        public URLConnection openConnection(URL url) throws IOException {
            opened.add(url.toString());
            if ("https".equals(url.getProtocol())) {
                return new URL("http", url.getHost(), url.getPort(), url.getFile()).openConnection();
            }
            return url.openConnection();
        }
    }

    /** Monotonic and wall clocks that a test moves independently. */
    static final class ManualClock extends SdkClock {
        final AtomicLong wallOffsetMs = new AtomicLong();
        final AtomicLong monotonicOffsetMs = new AtomicLong();
        int wallReads;
        long wallStepAfterFirstReadMs;

        @Override
        long monotonicNanos() {
            return System.nanoTime() + monotonicOffsetMs.get() * 1000000L;
        }

        @Override
        synchronized long wallMillis() {
            long now = System.currentTimeMillis() + wallOffsetMs.get();
            if (++wallReads == 1) {
                wallOffsetMs.addAndGet(wallStepAfterFirstReadMs);   // the network sets the clock
            }
            return now;
        }
    }

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void route(String path, final Answer answer) {
        server.createContext(path, new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                paths.add(ex.getRequestURI().getPath());
                answer.handle(ex, AuthorizeUrl.query(ex.getRequestURI().getRawQuery()));
            }
        });
    }

    interface Answer {
        void handle(HttpExchange ex, Map<String, String> p) throws IOException;
    }

    private static void redirect(HttpExchange ex, String... locations) throws IOException {
        for (String l : locations) {
            ex.getResponseHeaders().add("Location", l);
        }
        ex.sendResponseHeaders(302, -1);
        ex.close();
    }

    private String url(String scheme, String extra) {
        return scheme + "://127.0.0.1:" + port + "/authorize?response_type=code&client_id=bank-lab"
                + "&redirect_uri=" + AuthorizeUrl.encode("https://bank.example/cb")
                + "&scope=" + AuthorizeUrl.encode("openid number-verification:verify")
                + "&state=" + STATE + "&nonce=n-1&code_challenge=abcDEF123_-&code_challenge_method=S256"
                + "&prompt=none" + extra;
    }

    private String url() {
        return url("http", "");
    }

    private NumberVerification.Builder sdk(final Network cellular) {
        return NumberVerification.builder(null)
                .allowInsecureHttpForLab(true)
                .bearerSource(new NumberVerification.BearerSource() {
                    @Override
                    public CellularBearer acquire(CellularRequirement need, long timeoutMs)
                            throws CellularUnavailableException {
                        if (cellular == null) {
                            throw new CellularUnavailableException(need, AccessTech.WIFI);
                        }
                        return CellularBearer.fromNetwork(cellular, AccessTech.LTE);
                    }
                });
    }

    private static String error(final NumberVerification nv, final String url) {
        return assertThrows(AuthorizationException.class, () -> nv.authorize(url)).error();
    }

    private void callbackWith(final String query) {
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, p.get("redirect_uri") + "?" + query);
            }
        });
    }

    // ---- H1 (P1): no https -> http hop, even with the lab switch --------------

    @Test
    void anHttpsChainNeverStepsDownToHttpEvenInTheLab() {
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "http://127.0.0.1:" + port + "/operator/hop?state=" + p.get("state"));
            }
        });
        route("/operator/hop", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "https://bank.example/cb?code=leaked&state=" + p.get("state"));
            }
        });
        HttpsAsHttp cellular = new HttpsAsHttp();
        AuthorizationException ex = assertThrows(AuthorizationException.class,
                () -> sdk(cellular).build().authorize(url("https", "")));
        assertEquals("invalid_response", ex.error());
        assertEquals(302, ex.httpStatus());
        assertEquals(1, cellular.opened.size(), "the http hop is never loaded: " + cellular.opened);
        assertFalse(paths.contains("/operator/hop"));
    }

    @Test
    void anHttpsChainMayGoOnOverHttps() throws Exception {
        // guards unchanged behaviour: https -> https is followed
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "https://127.0.0.1:" + port + "/operator/hop?state=" + p.get("state"));
            }
        });
        route("/operator/hop", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "https://bank.example/cb?code=ok&state=" + p.get("state"));
            }
        });
        assertEquals("ok", sdk(new HttpsAsHttp()).build().authorize(url("https", "")).code());
    }

    // ---- H2 (P4): no userinfo, no fragment ------------------------------------

    @Test
    void userinfoAndFragmentAreRefusedBeforeAnyNetwork() {
        String ok = url();
        String[] bad = {
            ok.replace("http://127.0.0.1", "http://alice:pw@127.0.0.1"),
            ok + "#frag",
            ok.replace(AuthorizeUrl.encode("https://bank.example/cb"),
                    AuthorizeUrl.encode("https://alice@bank.example/cb")),
            ok.replace(AuthorizeUrl.encode("https://bank.example/cb"),
                    AuthorizeUrl.encode("https://bank.example/cb#frag")),
        };
        for (final String u : bad) {
            IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                    () -> sdk(new HttpsAsHttp()).build().authorize(u), u);
            assertTrue(ex.getMessage().contains("userinfo") || ex.getMessage().contains("fragment"),
                    ex.getMessage());
            assertFalse(ex.getMessage().contains("alice") || ex.getMessage().contains("frag#"),
                    "no URL text in the message");
        }
        assertTrue(paths.isEmpty(), "nothing left the device");
    }

    // ---- H3 (P5): callback matching -------------------------------------------

    @Test
    void theCallbackIsRecognisedAfterDefaultPortNormalisation() {
        AuthorizeUrl https = AuthorizeUrl.parse(url("https", ""), false);
        assertTrue(https.isRedirect(URI.create("https://bank.example:443/cb?code=x")), "default port");
        assertTrue(https.isRedirect(URI.create("HTTPS://Bank.Example/cb?code=x")), "letter case of scheme/host");
        assertFalse(https.isRedirect(URI.create("https://bank.example:8443/cb")), "other port");
        assertFalse(https.isRedirect(URI.create("https://bank.example/cb2")), "other path");
        assertFalse(https.isRedirect(URI.create("https://bank.example/CB")), "path is exact");
        assertFalse(https.isRedirect(URI.create("https://other.example/cb")), "other host");
        assertFalse(https.isRedirect(URI.create("http://bank.example/cb")), "other scheme");
        assertFalse(https.isRedirect(URI.create("http://bank.example:443/cb")), "http on 443 is not https");

        AuthorizeUrl explicit = AuthorizeUrl.parse(url("https", "").replace(
                AuthorizeUrl.encode("https://bank.example/cb"),
                AuthorizeUrl.encode("https://bank.example:443/cb")), false);
        assertTrue(explicit.isRedirect(URI.create("https://bank.example/cb")), "default port, other way");

        AuthorizeUrl plain = AuthorizeUrl.parse(url("https", "").replace(
                AuthorizeUrl.encode("https://bank.example/cb"),
                AuthorizeUrl.encode("http://bank.example/cb")), false);
        assertTrue(plain.isRedirect(URI.create("http://bank.example:80/cb")), "http default port");
    }

    @Test
    void aPrivateUseSchemeCallbackIsStillRecognised() {
        // RFC 8252 §7.1: a native app may register a private-use URI scheme. It has no
        // default port, so it is compared by authority, as before the port normalisation.
        AuthorizeUrl app = AuthorizeUrl.parse(url("https", "").replace(
                AuthorizeUrl.encode("https://bank.example/cb"),
                AuthorizeUrl.encode("com.bank.app://callback/done")), false);
        assertTrue(app.isRedirect(URI.create("com.bank.app://callback/done?code=x")), "same scheme, authority, path");
        assertTrue(app.isRedirect(URI.create("COM.BANK.APP://CALLBACK/done?code=x")), "letter case of scheme/authority");
        assertFalse(app.isRedirect(URI.create("com.bank.app://other/done")), "other authority");
        assertFalse(app.isRedirect(URI.create("com.bank.app://callback/other")), "other path");
        assertFalse(app.isRedirect(URI.create("com.evil.app://callback/done")), "other scheme");
    }

    @Test
    void aCallbackWithADefaultPortIsCaughtNotLoaded() throws Exception {
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "https://bank.example:443/cb?code=c443&state=" + p.get("state"));
            }
        });
        HttpsAsHttp cellular = new HttpsAsHttp();
        assertEquals("c443", sdk(cellular).build().authorize(url()).code());
        assertEquals(1, cellular.opened.size(), "the bank's callback is never loaded");
    }

    // ---- H4 (P6): expected issuer ---------------------------------------------

    @Test
    void withAnExpectedIssuerTheCallbackMustCarryIt() throws Exception {
        callbackWith("code=c1&state=" + STATE + "&iss=" + AuthorizeUrl.encode(ISS));
        assertEquals("c1", sdk(new HttpsAsHttp()).expectedIssuer(ISS).build().authorize(url()).code());
    }

    @Test
    void aMissingIssuerIsRefusedWhenOneIsExpected() {
        callbackWith("code=c1&state=" + STATE);
        assertEquals(AuthorizationException.INVALID_ISSUER,
                error(sdk(new HttpsAsHttp()).expectedIssuer(ISS).build(), url()));
    }

    @Test
    void anotherIssuerIsRefusedBySimpleStringComparison() {
        callbackWith("code=c1&state=" + STATE + "&iss=" + AuthorizeUrl.encode(ISS + "/"));
        assertEquals(AuthorizationException.INVALID_ISSUER,
                error(sdk(new HttpsAsHttp()).expectedIssuer(ISS).build(), url()));
    }

    @Test
    void anErrorCallbackFromAnotherIssuerIsAnIssuerRefusal() {
        callbackWith("error=access_denied&state=" + STATE + "&iss=" + AuthorizeUrl.encode("https://evil.example"));
        assertEquals(AuthorizationException.INVALID_ISSUER,
                error(sdk(new HttpsAsHttp()).expectedIssuer(ISS).build(), url()));
    }

    @Test
    void withoutAnExpectedIssuerAnIssOnTheCallbackIsIgnored() throws Exception {
        // guards unchanged behaviour
        callbackWith("code=c1&state=" + STATE + "&iss=" + AuthorizeUrl.encode("https://anything.example"));
        assertEquals("c1", sdk(new HttpsAsHttp()).build().authorize(url()).code());
    }

    // ---- H5 (Web P9): state on an error callback ------------------------------

    @Test
    void anErrorCallbackWithoutStateIsAStateMismatch() {
        callbackWith("error=access_denied");
        assertEquals("invalid_state", error(sdk(new HttpsAsHttp()).build(), url()));
    }

    @Test
    void anErrorCallbackWithAnotherStateIsAStateMismatch() {
        callbackWith("error=access_denied&state=someone-else");
        assertEquals("invalid_state", error(sdk(new HttpsAsHttp()).build(), url()));
    }

    @Test
    void anErrorCallbackForThisRequestKeepsTheServersCode() {
        // guards unchanged behaviour
        callbackWith("error=login_required&state=" + STATE);
        assertEquals("login_required", error(sdk(new HttpsAsHttp()).build(), url()));
    }

    // ---- H6 (P7): monotonic budget --------------------------------------------

    @Test
    void aWallClockStepDoesNotEndTheCall() throws Exception {
        callbackWith("code=c1&state=" + STATE);
        ManualClock clock = new ManualClock();
        clock.wallStepAfterFirstReadMs = 3600000L;     // NITZ sets the clock an hour ahead
        assertEquals("c1", sdk(new HttpsAsHttp()).clock(clock).build().authorize(url()).code());
    }

    @Test
    void theBudgetRunsOnTheMonotonicClock() {
        callbackWith("code=c1&state=" + STATE);
        final ManualClock clock = new ManualClock();
        NumberVerification nv = NumberVerification.builder(null)
                .allowInsecureHttpForLab(true)
                .clock(clock)
                .bearerSource(new NumberVerification.BearerSource() {
                    @Override
                    public CellularBearer acquire(CellularRequirement need, long timeoutMs)
                            throws CellularUnavailableException {
                        clock.monotonicOffsetMs.addAndGet(20000L);   // the radio took 20 s
                        return CellularBearer.fromNetwork(new HttpsAsHttp(), AccessTech.LTE);
                    }
                }).build();
        assertThrows(SocketTimeoutException.class, () -> nv.authorize(url()));
        assertTrue(paths.isEmpty(), "no request after the budget");
    }

    // ---- H7 (P17): the token source is inside the budget -----------------------

    @Test
    void aTokenThatArrivesAfterTheBudgetSendsNothing() {
        callbackWith("code=c1&state=" + STATE);
        final ManualClock clock = new ManualClock();
        @SuppressWarnings("deprecation")
        NumberVerification nv = sdk(null).clock(clock).operatorTokens(new OperatorTokenSource() {
            @Override
            public String fetch() {
                clock.monotonicOffsetMs.addAndGet(16000L);   // the entitlement server took 16 s
                return TOKEN;
            }
        }).build();
        assertThrows(SocketTimeoutException.class, () -> nv.authorize(url()));
        assertTrue(paths.isEmpty(), "no request after the budget");
    }

    // ---- H8 (P12): operator token refused by the gateway ----------------------

    @Test
    void aGatewayThatRefusesTheDeviceTokenIsADistinctOutcome() {
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, p.get("redirect_uri") + "?error=invalid_request"
                        + "&error_description=operatortoken+login_hint+is+not+accepted&state=" + p.get("state"));
            }
        });
        @SuppressWarnings("deprecation")
        NumberVerification nv = sdk(null).operatorTokens(new OperatorTokenSource() {
            @Override
            public String fetch() {
                return TOKEN;
            }
        }).build();
        AuthorizationException ex = assertThrows(AuthorizationException.class, () -> nv.authorize(url()));
        assertEquals(AuthorizationException.OPERATOR_TOKEN_NOT_ACCEPTED, ex.error());
        assertFalse(ex.getMessage().contains(TOKEN));
    }

    @Test
    void invalidRequestOnTheNetworkPathIsReportedAsIs() {
        // guards unchanged behaviour: only the token path is renamed
        callbackWith("error=invalid_request&state=" + STATE);
        assertEquals("invalid_request", error(sdk(new HttpsAsHttp()).build(), url()));
    }

    // ---- H9 (P23): two different Location headers -----------------------------

    @Test
    void twoDifferentLocationHeadersAreRefused() {
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, p.get("redirect_uri") + "?code=first&state=" + p.get("state"),
                        p.get("redirect_uri") + "?code=second&state=" + p.get("state"));
            }
        });
        AuthorizationException ex = assertThrows(AuthorizationException.class,
                () -> sdk(new HttpsAsHttp()).build().authorize(url()));
        assertEquals("invalid_response", ex.error());
        assertEquals(302, ex.httpStatus());
    }

    @Test
    void aRepeatedIdenticalLocationIsOneLocation() throws Exception {
        // guards unchanged behaviour
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                String l = p.get("redirect_uri") + "?code=same&state=" + p.get("state");
                redirect(ex, l, l);
            }
        });
        assertEquals("same", sdk(new HttpsAsHttp()).build().authorize(url()).code());
    }

    // ---- H11 (P2): redirect host allow-list -----------------------------------

    private void hopTo(final String host) {
        route("/authorize", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "http://" + host + ":" + port + "/operator/hop?state=" + p.get("state"));
            }
        });
        route("/operator/hop", new Answer() {
            @Override
            public void handle(HttpExchange ex, Map<String, String> p) throws IOException {
                redirect(ex, "https://bank.example/cb?code=hop&state=" + p.get("state"));
            }
        });
    }

    @Test
    void aHopToAHostOutsideTheAllowListIsNotLoaded() {
        hopTo("localhost");
        AuthorizationException ex = assertThrows(AuthorizationException.class,
                () -> sdk(new HttpsAsHttp()).allowedRedirectHosts("127.0.0.1").build().authorize(url()));
        assertEquals("invalid_response", ex.error());
        assertFalse(paths.contains("/operator/hop"));
    }

    @Test
    void aHopToAListedHostIsFollowedWhateverTheLetterCase() throws Exception {
        hopTo("localhost");
        assertEquals("hop", sdk(new HttpsAsHttp()).allowedRedirectHosts("127.0.0.1", "LocalHost")
                .build().authorize(url()).code());
    }

    @Test
    void withoutAnAllowListAnyHostIsFollowed() throws Exception {
        // guards unchanged behaviour
        hopTo("localhost");
        assertEquals("hop", sdk(new HttpsAsHttp()).build().authorize(url()).code());
    }
}
