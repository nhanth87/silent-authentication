/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Tests: SilentLogin — SIM-based (TS.43 operator token, presented by the bank
 * backend) first, network-based /authorize as the fallback, every row of the
 * shared contract S1-S6.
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
import java.net.URL;
import java.net.URLConnection;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SilentLoginTest {

    private static final String TOKEN = "tk-SECRET-op-token-7f3a";
    private static final String STATE = "st-SECRET-9b2c";
    private static final String CODE = "c0de-SECRET-net";

    private HttpServer server;
    private String base;
    private final List<String> authorizeHits = Collections.synchronizedList(new ArrayList<String>());

    /** The "cellular" Network handle: a plain connection, counted. */
    static final class FakeCellular extends Network {
        final AtomicInteger opened = new AtomicInteger();

        @Override
        public URLConnection openConnection(URL url) throws IOException {
            opened.incrementAndGet();
            return url.openConnection();
        }
    }

    /** A token source the test scripts: a value, a failure, or a slow answer. */
    static final class Source implements OperatorTokenSource {
        final AtomicInteger calls = new AtomicInteger();
        String token = TOKEN;
        IOException ioFailure;
        RuntimeException runtimeFailure;
        StepClock clock;
        long takesMs;

        @Override
        public String fetch() throws IOException {
            calls.incrementAndGet();
            if (clock != null) {
                clock.nanos += takesMs * 1000000L;
            }
            if (ioFailure != null) {
                throw ioFailure;
            }
            if (runtimeFailure != null) {
                throw runtimeFailure;
            }
            return token;
        }
    }

    /** A monotonic clock the source moves forward. */
    static final class StepClock extends SdkClock {
        long nanos = 5000000000L;

        @Override
        long monotonicNanos() {
            return nanos;
        }

        @Override
        long wallMillis() {
            return 1700000000000L;
        }
    }

    /** The bank backend adapter, with every call recorded. */
    final class Bank implements SilentLogin.Backend<Boolean> {
        final List<String> tokensSeen = new ArrayList<String>();
        final AtomicInteger starts = new AtomicInteger();
        final List<String> completed = new ArrayList<String>();
        Boolean simAnswer = Boolean.TRUE;
        Boolean networkAnswer = Boolean.TRUE;
        IOException simFailure;
        IOException startFailure;
        IOException completeFailure;
        String url;

        @Override
        public Boolean withOperatorToken(String operatorToken) throws IOException {
            tokensSeen.add(operatorToken);
            if (simFailure != null) {
                throw simFailure;
            }
            return simAnswer;
        }

        @Override
        public String startNetworkLogin() throws IOException {
            starts.incrementAndGet();
            if (startFailure != null) {
                throw startFailure;
            }
            return url != null ? url : authorizeUrl();
        }

        @Override
        public Boolean completeNetworkLogin(String code, String state) throws IOException {
            completed.add(code + "|" + state);
            if (completeFailure != null) {
                throw completeFailure;
            }
            return networkAnswer;
        }
    }

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private String authorizeUrl() {
        return base + "/authorize?response_type=code&client_id=bank-lab"
                + "&redirect_uri=" + AuthorizeUrl.encode("https://bank.example/cb")
                + "&scope=" + AuthorizeUrl.encode("openid number-verification:verify")
                + "&state=" + STATE + "&nonce=n-1&code_challenge=abcDEF123_-&code_challenge_method=S256"
                + "&prompt=none";
    }

    /** /authorize like the SAS on the network path: a code, or a refusal. */
    private void authorizeAnswers(final String error) {
        server.createContext("/authorize", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                Map<String, String> p = AuthorizeUrl.query(ex.getRequestURI().getRawQuery());
                authorizeHits.add(ex.getRequestURI().getRawQuery());
                String to = p.get("redirect_uri") + (error == null ? "?code=" + CODE : "?error=" + error)
                        + "&state=" + p.get("state");
                ex.getResponseHeaders().add("Location", to);
                ex.sendResponseHeaders(302, -1);
                ex.close();
            }
        });
    }

    private SilentLogin.Builder login(final FakeCellular cellular) {
        return SilentLogin.builder(null)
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

    // ------------------------------------------------------------ v2 succeeds

    @Test
    void simBasedAnswerNeverStartsTheNetworkLogin() throws Exception {
        authorizeAnswers(null);
        FakeCellular cell = new FakeCellular();
        Source source = new Source();
        Bank bank = new Bank();

        SilentLogin.Result<Boolean> r = login(cell).operatorTokens(source).build().run(bank);

        assertEquals(SilentLogin.Path.SIM_BASED, r.path());
        assertEquals(Boolean.TRUE, r.answer());
        assertNull(r.simReason());
        assertEquals(Collections.singletonList(TOKEN), bank.tokensSeen);
        assertEquals(0, bank.starts.get());
        assertTrue(bank.completed.isEmpty());
        assertEquals(0, cell.opened.get(), "no request on the bearer");
        assertTrue(authorizeHits.isEmpty());
    }

    @Test
    void aFalseVerdictOnAUsableTokenIsTheAnswerNotAFallback() throws Exception {
        authorizeAnswers(null);
        Bank bank = new Bank();
        bank.simAnswer = Boolean.FALSE;

        SilentLogin.Result<Boolean> r = login(new FakeCellular()).operatorTokens(new Source()).build().run(bank);

        assertEquals(SilentLogin.Path.SIM_BASED, r.path());
        assertEquals(Boolean.FALSE, r.answer());
        assertEquals(0, bank.starts.get(), "\"not this number\" never tries v1");
    }

    @Test
    void theTokenIsTrimmedOfNothingAndHandedOverAsIs() throws Exception {
        Bank bank = new Bank();
        Source source = new Source();
        source.token = "  " + TOKEN + "  ";
        login(new FakeCellular()).operatorTokens(source).build().run(bank);
        assertEquals(Collections.singletonList(source.token), bank.tokensSeen,
                "the SDK does not edit a token it cannot interpret");
    }

    // ------------------------------------------------------------ v2 -> v1

    @Test
    void anUnusableTokenFallsBackToTheNetworkLogin() throws Exception {
        authorizeAnswers(null);
        FakeCellular cell = new FakeCellular();
        Bank bank = new Bank();
        bank.simAnswer = null;

        SilentLogin.Result<Boolean> r = login(cell).operatorTokens(new Source()).build().run(bank);

        assertEquals(SilentLogin.Path.NETWORK, r.path());
        assertEquals(Boolean.TRUE, r.answer());
        assertEquals(SilentLogin.TOKEN_UNUSABLE, r.simReason());
        assertEquals("token_unusable", r.simReason());
        assertEquals(1, bank.starts.get());
        assertEquals(Collections.singletonList(CODE + "|" + STATE), bank.completed);
        assertEquals(1, cell.opened.get());
        assertEquals(1, authorizeHits.size());
        assertFalse(authorizeHits.get(0).contains("login_hint"), "the token never goes into a URL");
        assertFalse(authorizeHits.get(0).contains(TOKEN));
    }

    @Test
    void noSourceMeansNoTokenSourceAndTheNetworkLogin() throws Exception {
        authorizeAnswers(null);
        Bank bank = new Bank();
        SilentLogin.Result<Boolean> r = login(new FakeCellular()).build().run(bank);
        assertEquals(SilentLogin.Path.NETWORK, r.path());
        assertEquals("no_token_source", r.simReason());
        assertTrue(bank.tokensSeen.isEmpty());
    }

    @Test
    void aNullOrBlankTokenIsNoToken() throws Exception {
        authorizeAnswers(null);
        for (String nothing : new String[] {null, "", "   \t"}) {
            Bank bank = new Bank();
            Source source = new Source();
            source.token = nothing;
            SilentLogin.Result<Boolean> r = login(new FakeCellular()).operatorTokens(source).build().run(bank);
            assertEquals(SilentLogin.Path.NETWORK, r.path());
            assertEquals("no_token", r.simReason());
            assertTrue(bank.tokensSeen.isEmpty(), "nothing is presented to the backend");
        }
    }

    @Test
    void aSourceThatThrowsIsTokenSourceFailed() throws Exception {
        authorizeAnswers(null);
        Source io = new Source();
        io.ioFailure = new IOException("operator app unreachable");
        Source rt = new Source();
        rt.runtimeFailure = new IllegalStateException("carrier service crashed");
        for (Source source : new Source[] {io, rt}) {
            Bank bank = new Bank();
            SilentLogin.Result<Boolean> r = login(new FakeCellular()).operatorTokens(source).build().run(bank);
            assertEquals(SilentLogin.Path.NETWORK, r.path());
            assertEquals("token_source_failed", r.simReason());
            assertTrue(bank.tokensSeen.isEmpty());
        }
    }

    @Test
    void aTokenReturnedAfterTheBudgetIsDropped() throws Exception {
        authorizeAnswers(null);
        StepClock clock = new StepClock();
        Source source = new Source();
        source.clock = clock;
        source.takesMs = 10001;
        Bank bank = new Bank();

        SilentLogin.Result<Boolean> r = login(new FakeCellular()).operatorTokens(source).clock(clock)
                .build().run(bank);

        assertEquals(SilentLogin.Path.NETWORK, r.path());
        assertEquals("token_source_timeout", r.simReason());
        assertTrue(bank.tokensSeen.isEmpty(), "a late token is never presented");
    }

    @Test
    void aTokenReturnedWithinTheBudgetIsUsed() throws Exception {
        authorizeAnswers(null);
        StepClock clock = new StepClock();
        Source source = new Source();
        source.clock = clock;
        source.takesMs = 2999;
        Bank bank = new Bank();

        SilentLogin.Result<Boolean> r = login(new FakeCellular()).operatorTokens(source).simBudgetMs(3000)
                .clock(clock).build().run(bank);

        assertEquals(SilentLogin.Path.SIM_BASED, r.path());
        source.takesMs = 3001;
        r = login(new FakeCellular()).operatorTokens(source).simBudgetMs(3000).clock(clock).build().run(new Bank());
        assertEquals("token_source_timeout", r.simReason());
    }

    // ------------------------------------------------------------ v1 fails too

    @Test
    void bothPathsFailingCarriesBothReasons() throws Exception {
        Bank bank = new Bank();
        bank.simAnswer = null;
        Source source = new Source();

        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(null).operatorTokens(source).build().run(bank));

        assertEquals("token_unusable", e.simReason());
        assertEquals("cellular_unavailable", e.networkError());
        assertEquals(1, source.calls.get(), "v1 has no token source of its own (S6)");
        assertTrue(e instanceof IOException);
    }

    @Test
    void anOAuthRefusalOnTheNetworkPathIsTheNetworkError() throws Exception {
        authorizeAnswers("access_denied");
        Bank bank = new Bank();
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).build().run(bank));
        assertEquals("no_token_source", e.simReason());
        assertEquals("access_denied", e.networkError());
        assertTrue(bank.completed.isEmpty(), "no code, nothing to complete");
    }

    @Test
    void aBadAuthorizeUrlIsANetworkErrorNotACrash() throws Exception {
        Bank bank = new Bank();
        bank.url = authorizeUrl().replace("&prompt=none", "");
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).build().run(bank));
        assertEquals("invalid_authorize_url", e.networkError());
    }

    @Test
    void aTransportFailureOnTheNetworkPathIsNetworkError() throws Exception {
        Bank bank = new Bank();
        bank.url = authorizeUrl().replace(base, "http://127.0.0.1:1");
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).build().run(bank));
        assertEquals("network_error", e.networkError());
    }

    @Test
    void aNullNetworkAnswerIsNeverAnAnswer() throws Exception {
        authorizeAnswers(null);
        Bank bank = new Bank();
        bank.networkAnswer = null;
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).build().run(bank));
        assertEquals("no_answer", e.networkError());
    }

    // ------------------------------------------------------------ modes

    @Test
    void networkOnlyNeverCallsTheSource() throws Exception {
        authorizeAnswers(null);
        Source source = new Source();
        Bank bank = new Bank();
        SilentLogin.Result<Boolean> r = login(new FakeCellular()).mode(SilentLogin.Mode.NETWORK_ONLY)
                .operatorTokens(source).build().run(bank);
        assertEquals(SilentLogin.Path.NETWORK, r.path());
        assertNull(r.simReason(), "v2 was skipped, not failed");
        assertEquals(0, source.calls.get());
        assertTrue(bank.tokensSeen.isEmpty());
    }

    @Test
    void networkOnlyFailureHasNoSimReason() throws Exception {
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(null).mode(SilentLogin.Mode.NETWORK_ONLY).operatorTokens(new Source()).build()
                        .run(new Bank()));
        assertNull(e.simReason());
        assertEquals("cellular_unavailable", e.networkError());
    }

    @Test
    void simOnlyNeverStartsTheNetworkLogin() throws Exception {
        authorizeAnswers(null);
        Bank bank = new Bank();
        bank.simAnswer = null;
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).mode(SilentLogin.Mode.SIM_ONLY).operatorTokens(new Source())
                        .build().run(bank));
        assertEquals("token_unusable", e.simReason());
        assertNull(e.networkError(), "v1 never ran");
        assertEquals(0, bank.starts.get());
        assertTrue(authorizeHits.isEmpty());

        e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).mode(SilentLogin.Mode.SIM_ONLY).build().run(bank));
        assertEquals("no_token_source", e.simReason());
        assertEquals(0, bank.starts.get());
    }

    @Test
    void simOnlySucceeds() throws Exception {
        SilentLogin.Result<Boolean> r = login(null).mode(SilentLogin.Mode.SIM_ONLY).operatorTokens(new Source())
                .build().run(new Bank());
        assertEquals(SilentLogin.Path.SIM_BASED, r.path());
        assertEquals(Boolean.TRUE, r.answer());
    }

    @Test
    void theDefaultModeIsSimThenNetwork() {
        assertEquals(SilentLogin.Mode.SIM_THEN_NETWORK, login(null).build().mode());
        assertEquals(SilentLogin.Mode.SIM_THEN_NETWORK, login(null).mode(null).build().mode());
        assertEquals(10000L, login(null).build().simBudgetMs());
        assertThrows(IllegalArgumentException.class, () -> login(null).simBudgetMs(0));
        assertThrows(IllegalArgumentException.class, () -> login(null).build().run(null));
    }

    // ------------------------------------------------------------ S4: the bank is down

    @Test
    void aBackendFailurePresentingTheTokenEndsTheCall() throws Exception {
        authorizeAnswers(null);
        Bank bank = new Bank();
        bank.simFailure = new IOException("bank backend unreachable");
        IOException e = assertThrows(IOException.class,
                () -> login(new FakeCellular()).operatorTokens(new Source()).build().run(bank));
        assertSame(bank.simFailure, e);
        assertEquals(0, bank.starts.get(), "no fallback when the bank is down");
    }

    @Test
    void aBackendFailureOnTheNetworkPathEndsTheCall() throws Exception {
        authorizeAnswers(null);
        Bank starting = new Bank();
        starting.startFailure = new IOException("bank backend unreachable");
        assertSame(starting.startFailure, assertThrows(IOException.class,
                () -> login(new FakeCellular()).build().run(starting)));

        Bank completing = new Bank();
        completing.completeFailure = new IOException("bank backend unreachable");
        assertSame(completing.completeFailure, assertThrows(IOException.class,
                () -> login(new FakeCellular()).build().run(completing)));
    }

    // ------------------------------------------------------------ S5: nothing leaks

    @Test
    void neitherResultNorErrorCarriesTheTokenTheCodeOrTheState() throws Exception {
        authorizeAnswers(null);
        Bank bank = new Bank();
        bank.simAnswer = null;
        SilentLogin.Result<Boolean> r = login(new FakeCellular()).operatorTokens(new Source()).build().run(bank);
        assertNoSecret(r.toString());

        authorizeAnswers2("access_denied");
        SilentLogin.SilentLoginException e = assertThrows(SilentLogin.SilentLoginException.class,
                () -> login(new FakeCellular()).operatorTokens(new Source()).build().run(bank));
        assertNoSecret(e.getMessage());
        assertNoSecret(e.toString());
        for (Throwable t = e.getCause(); t != null; t = t.getCause()) {
            assertNoSecret(String.valueOf(t.getMessage()));
        }
        assertNoSecret(login(null).operatorTokens(new Source()).build().toString());
    }

    /** Replaces the /authorize handler with a refusing one. */
    private void authorizeAnswers2(String error) {
        server.removeContext("/authorize");
        authorizeAnswers(error);
    }

    private static void assertNoSecret(String text) {
        assertFalse(text.contains(TOKEN), text);
        assertFalse(text.contains("SECRET"), text);
        assertFalse(text.contains(STATE), text);
        assertFalse(text.contains(CODE), text);
    }
}
