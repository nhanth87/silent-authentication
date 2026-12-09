/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;

/**
 * One silent login: SIM-based first (a GSMA TS.43 temporary operator token,
 * presented by the bank backend), network-based as the fallback (the silent
 * {@code /authorize} of {@link NumberVerification} over mobile data).
 *
 * <h2>Who does what</h2>
 * <pre>
 *  app ──► SilentLogin.run(backend)
 *  v2  OperatorTokenSource.fetch()        (operator app / OS service / lab ECS)
 *      backend.withOperatorToken(token) ─► bank backend ─► gateway
 *          JWT bearer sub=operatortoken:… (or CIBA login_hint=operatortoken:…)
 *          ─► POST /number-verification/v2/verify ─► T          path SIM_BASED
 *      the token never goes into a URL; the device never calls the gateway with it
 *  v1  backend.startNetworkLogin()        ─► /authorize URL (PKCE S256, state, prompt=none)
 *      NumberVerification.authorize(url)  ─► code + state over the cellular bearer
 *      backend.completeNetworkLogin(code, state) ─► T                 path NETWORK
 * </pre>
 *
 * <h2>States and outcomes ({@link Mode#SIM_THEN_NETWORK})</h2>
 * <pre>
 *  SOURCE? ─none──────────────────────────► no_token_source ─┐
 *     │                                                       │
 *  FETCH ─threw──────────────────────────► token_source_failed ┤
 *     ├─returned after the v2 budget─────► token_source_timeout┤ (token dropped)
 *     ├─null / blank─────────────────────► no_token ───────────┤
 *  PRESENT backend.withOperatorToken                           │
 *     ├─T (true or false) ─► Result(SIM_BASED, T)              │
 *     ├─unusable (null) ───► token_unusable ───────────────────┤
 *     └─IOException ───────► thrown as is (the bank is down)   │
 *  NETWORK ◄───────────────────────────────────────────────────┘
 *     ├─code ─► completeNetworkLogin ─► Result(NETWORK, T, simReason)
 *     ├─refused / no cellular / transport ─► SilentLoginException(simReason, networkError)
 *     └─backend IOException ─► thrown as is
 * </pre>
 * {@link Mode#NETWORK_ONLY} starts at NETWORK and reports no {@code simReason};
 * {@link Mode#SIM_ONLY} never reaches NETWORK: a v2 failure is a
 * {@link SilentLoginException} with a null {@code networkError}.
 *
 * <p>A usable token whose verification says "not this number" is the bank's
 * answer, not a reason to try v1: only the five v2 reason codes above fall back.
 * Every {@link SilentLoginException} is a fallback signal for the app (OTP,
 * passkey); nothing but the bank backend's answer ever means "verified".</p>
 *
 * <h2>Timeouts</h2>
 * <table>
 *   <caption>defaults</caption>
 *   <tr><td>token source (v2 budget)</td><td>10 s</td><td>{@code token_source_timeout}, then v1</td></tr>
 *   <tr><td>network path (v1)</td><td>{@link NumberVerification} budget, 15 s</td><td>{@code timeout}</td></tr>
 *   <tr><td>bank backend calls</td><td>the adapter's own</td><td>its exception, no fallback</td></tr>
 * </table>
 * The source is synchronous and runs on the calling thread; the SDK starts no
 * thread, so it cannot stop a slow source. It measures the call on the
 * monotonic clock and drops a token returned after the budget.
 *
 * <h2>Privacy</h2>
 * Nothing is logged. {@link Result#toString()} and every exception message carry
 * the path and reason codes only — never the token, the code or the state.
 *
 * <h2>Threading</h2>
 * {@link #run(Backend)} blocks: call it off the main thread and outside the
 * Activity lifecycle (a ViewModel scope or a worker). To cancel, interrupt the
 * calling thread.
 */
public final class SilentLogin {

    /** v2 not attempted: no {@link OperatorTokenSource} was configured. */
    public static final String NO_TOKEN_SOURCE = "no_token_source";
    /** v2 not attempted: the source returned null or a blank token. */
    public static final String NO_TOKEN = "no_token";
    /** v2 not attempted: the source threw. */
    public static final String TOKEN_SOURCE_FAILED = "token_source_failed";
    /** v2 not attempted: the source answered after the v2 budget; its token was dropped. */
    public static final String TOKEN_SOURCE_TIMEOUT = "token_source_timeout";
    /** v2 attempted: the bank backend could not redeem the token (expired, used, refused). */
    public static final String TOKEN_UNUSABLE = "token_unusable";

    /** Network-path error codes set by this class (OAuth errors pass through as they are). */
    static final String CELLULAR_UNAVAILABLE = "cellular_unavailable";
    static final String TIMEOUT = "timeout";
    static final String INTERRUPTED = "interrupted";
    static final String NETWORK_ERROR = "network_error";
    static final String INVALID_AUTHORIZE_URL = "invalid_authorize_url";
    static final String NO_ANSWER = "no_answer";

    /** Which paths {@link #run(Backend)} may take. */
    public enum Mode {
        /** SIM-based first, network-based when SIM-based cannot be used (default). */
        SIM_THEN_NETWORK,
        /** Network-based only; the token source is never called. */
        NETWORK_ONLY,
        /** SIM-based only; the network login is never started. */
        SIM_ONLY
    }

    /** The path that produced the answer. */
    public enum Path {
        /** GSMA TS.43 operator token, presented by the bank backend. */
        SIM_BASED,
        /** Silent {@code /authorize} over the cellular bearer. */
        NETWORK
    }

    /**
     * The app's link to its bank backend. Each method is one call to the bank's
     * server; an {@link IOException} means the bank could not be reached and ends
     * the login (no fallback: the other path needs the same backend).
     *
     * @param <T> the bank's answer, e.g. {@code Boolean} or a session object
     */
    public interface Backend<T> {

        /**
         * Hands the operator token to the bank backend, which presents it to the
         * gateway (JWT bearer or CIBA, {@code operatortoken:} subject) and verifies
         * the number.
         *
         * @return the bank's answer, a "not this number" answer included; null only
         *         when the token could not be redeemed (expired, already used,
         *         refused by the gateway) — then the SDK falls back to v1
         */
        T withOperatorToken(String operatorToken) throws IOException;

        /** @return the {@code /authorize} URL the backend built (PKCE S256, state, {@code prompt=none}) */
        String startNetworkLogin() throws IOException;

        /** @return the bank's answer once the backend redeemed the code; never null */
        T completeNetworkLogin(String code, String state) throws IOException;
    }

    /** What one login produced. {@link #toString()} names the path and reason only. */
    public static final class Result<T> {

        private final Path path;
        private final T answer;
        private final String simReason;

        Result(Path path, T answer, String simReason) {
            this.path = path;
            this.answer = answer;
            this.simReason = simReason;
        }

        public Path path() {
            return path;
        }

        /** The bank backend's answer, as the adapter returned it. */
        public T answer() {
            return answer;
        }

        /** Why v2 was not used when {@link #path()} is NETWORK; null when v2 was skipped or used. */
        public String simReason() {
            return simReason;
        }

        @Override
        public String toString() {
            return "SilentLogin.Result[path=" + path + ", simReason=" + simReason + "]";
        }
    }

    /**
     * Every allowed path failed: the app takes its fallback (OTP, passkey). Never
     * means "verified".
     */
    public static final class SilentLoginException extends IOException {

        private final String simReason;
        private final String networkError;

        SilentLoginException(String simReason, String networkError, Throwable cause) {
            super("silent login failed: sim=" + simReason + ", network=" + networkError
                    + " - fall back to OTP, never proceed");
            this.simReason = simReason;
            this.networkError = networkError;
            if (cause != null) {
                initCause(cause);
            }
        }

        /** The v2 reason code; null when v2 was skipped ({@link Mode#NETWORK_ONLY}). */
        public String simReason() {
            return simReason;
        }

        /**
         * The v1 error code ({@code cellular_unavailable}, an OAuth error such as
         * {@code access_denied}, {@code timeout}, {@code network_error},
         * {@code invalid_authorize_url}, {@code no_answer}, …); null when v1 did not
         * run ({@link Mode#SIM_ONLY}).
         */
        public String networkError() {
            return networkError;
        }
    }

    private final Mode mode;
    private final OperatorTokenSource operatorTokens;
    private final long simBudgetMs;
    private final SdkClock clock;
    private final NumberVerification network;

    private SilentLogin(Builder b) {
        this.mode = b.mode;
        this.operatorTokens = b.operatorTokens;
        this.simBudgetMs = b.simBudgetMs;
        this.clock = b.clock;
        // S6: the v1 NumberVerification is built here and never given a token
        // source, so it cannot carry the token in an /authorize URL.
        this.network = b.network.build();
    }

    /**
     * @param context an {@code android.content.Context}; typed {@code Object}
     *                because this module compiles without {@code android.jar}
     */
    public static Builder builder(Object context) {
        return new Builder(context);
    }

    Mode mode() {
        return mode;
    }

    long simBudgetMs() {
        return simBudgetMs;
    }

    /**
     * Runs the login. Blocking.
     *
     * @return the path taken and the bank's answer
     * @throws SilentLoginException every allowed path failed (fallback signal)
     * @throws IOException          the bank backend adapter failed; passed through as is
     */
    public <T> Result<T> run(Backend<T> backend) throws IOException {
        if (backend == null) {
            throw new IllegalArgumentException("backend is required");
        }
        String simReason = null;
        if (mode != Mode.NETWORK_ONLY) {
            String token;
            if (operatorTokens == null) {
                simReason = NO_TOKEN_SOURCE;
                token = null;
            } else {
                long started = clock.monotonicNanos();
                try {
                    token = operatorTokens.fetch();
                } catch (IOException | RuntimeException sourceFailed) {
                    token = null;
                    simReason = TOKEN_SOURCE_FAILED;
                }
                if (simReason == null && clock.monotonicNanos() - started > simBudgetMs * 1000000L) {
                    token = null;
                    simReason = TOKEN_SOURCE_TIMEOUT;
                } else if (simReason == null && (token == null || token.trim().isEmpty())) {
                    token = null;
                    simReason = NO_TOKEN;
                }
            }
            if (token != null) {
                T answer = backend.withOperatorToken(token);
                if (answer != null) {
                    return new Result<T>(Path.SIM_BASED, answer, null);
                }
                simReason = TOKEN_UNUSABLE;
            }
            if (mode == Mode.SIM_ONLY) {
                throw new SilentLoginException(simReason, null, null);
            }
        }

        String url = backend.startNetworkLogin();
        AuthorizationResult code;
        try {
            code = network.authorize(url);
        } catch (IllegalArgumentException badRequest) {
            // The backend built a request the SDK will not send (AuthorizeUrl rules).
            throw new SilentLoginException(simReason, INVALID_AUTHORIZE_URL, badRequest);
        } catch (IOException failed) {
            throw new SilentLoginException(simReason, networkError(failed), failed);
        }
        T answer = backend.completeNetworkLogin(code.code(), code.state());
        if (answer == null) {
            throw new SilentLoginException(simReason, NO_ANSWER, null);
        }
        return new Result<T>(Path.NETWORK, answer, simReason);
    }

    private static String networkError(IOException e) {
        if (e instanceof CellularUnavailableException) {
            return CELLULAR_UNAVAILABLE;
        }
        if (e instanceof AuthorizationException) {
            return ((AuthorizationException) e).error();
        }
        if (e instanceof SocketTimeoutException) {
            return TIMEOUT;
        }
        if (e instanceof InterruptedIOException) {
            return INTERRUPTED;
        }
        return NETWORK_ERROR;
    }

    @Override
    public String toString() {
        return "SilentLogin[mode=" + mode + ", tokenSource=" + (operatorTokens != null)
                + ", simBudgetMs=" + simBudgetMs + "]";
    }

    // ------------------------------------------------------------------ builder

    /** Configuration; every default is the production one. */
    public static final class Builder {

        private final NumberVerification.Builder network;
        private Mode mode = Mode.SIM_THEN_NETWORK;
        private OperatorTokenSource operatorTokens;
        private long simBudgetMs = 10000L;
        private SdkClock clock = SdkClock.SYSTEM;

        private Builder(Object context) {
            this.network = NumberVerification.builder(context);
        }

        /** Which paths may run; null means the default {@link Mode#SIM_THEN_NETWORK}. */
        public Builder mode(Mode value) {
            this.mode = value == null ? Mode.SIM_THEN_NETWORK : value;
            return this;
        }

        /**
         * Source of the TS.43 operator token for the SIM-based path; null (the
         * default) makes v2 unavailable ({@code no_token_source}). The token goes
         * to the bank backend only, never into a URL.
         */
        public Builder operatorTokens(OperatorTokenSource value) {
            this.operatorTokens = value;
            return this;
        }

        /** How long the token source may take; default 10 000 ms. */
        public Builder simBudgetMs(long value) {
            if (value <= 0) {
                throw new IllegalArgumentException("simBudgetMs must be positive");
            }
            this.simBudgetMs = value;
            return this;
        }

        /** v1: see {@link NumberVerification.Builder#requirement(CellularRequirement)}. */
        public Builder requirement(CellularRequirement value) {
            network.requirement(value);
            return this;
        }

        /** v1: see {@link NumberVerification.Builder#expectedIssuer(String)}. */
        public Builder expectedIssuer(String value) {
            network.expectedIssuer(value);
            return this;
        }

        /** v1: see {@link NumberVerification.Builder#allowedRedirectHosts(String...)}. */
        public Builder allowedRedirectHosts(String... hosts) {
            network.allowedRedirectHosts(hosts);
            return this;
        }

        /** v1: accepts {@code http://} hops. Lab only — never in a release build. */
        public Builder allowInsecureHttpForLab(boolean value) {
            network.allowInsecureHttpForLab(value);
            return this;
        }

        /** v1: see {@link NumberVerification.Builder#bearerSource(NumberVerification.BearerSource)} (dual SIM, tests). */
        public Builder bearerSource(NumberVerification.BearerSource value) {
            network.bearerSource(value);
            return this;
        }

        /** v1: the whole-call budget of the network path; see {@link NumberVerification.Builder#budgetMs(long)}. */
        public Builder networkBudgetMs(long value) {
            network.budgetMs(value);
            return this;
        }

        /** Test seam: the clock the v2 budget is measured on. */
        Builder clock(SdkClock value) {
            this.clock = value == null ? SdkClock.SYSTEM : value;
            return this;
        }

        public SilentLogin build() {
            return new SilentLogin(this);
        }
    }
}
