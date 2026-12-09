/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLConnection;
import java.nio.charset.Charset;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Device side of CAMARA Number Verification v2: carries the bank's OIDC
 * authorization request ({@code prompt=none}) over the operator's network and
 * returns the authorization code — silently, with no page, no SMS and no OTP.
 *
 * <h2>Who does what</h2>
 * <pre>
 *  app ──► bank backend      "start number verification"
 *          backend builds   /authorize?response_type=code&amp;client_id&amp;redirect_uri&amp;scope
 *                            &amp;state&amp;nonce&amp;code_challenge(S256)&amp;prompt=none
 *                            (keeps the code_verifier; authenticates with private_key_jwt)
 *  app ──► NumberVerification.authorize(url)
 *          ├─ cellular up?  requestNetwork(CELLULAR) ─► GET /authorize on that Network
 *          │                 operator sees the bearer's source address ─► subscriber
 *          └─ no cellular   OperatorTokenSource ─► GET /authorize&amp;login_hint=operatortoken:…
 *                            over the default route (Wi-Fi): SIM-based, GSMA TS.43
 *          ◄── 302 redirect_uri?code&amp;state   (caught, never loaded; state checked)
 *  app ──► bank backend      code
 *          backend ──► /token (authorization_code + code_verifier + private_key_jwt)
 *          backend ──► POST /number-verification/v2/verify {phoneNumber}
 *                      ◄── {"devicePhoneNumberVerified": true|false}
 * </pre>
 *
 * <h2>States and outcomes</h2>
 * <pre>
 *  VALIDATE ─bad request─► IllegalArgumentException            (backend bug)
 *     │
 *  CELLULAR ─granted──► AUTHORIZE(NETWORK) ─code─► AuthorizationResult
 *     │                     └─access_denied + token source ─► TOKEN
 *     └─not granted──► TOKEN ─token─► AUTHORIZE(OPERATOR_TOKEN) ─code─► AuthorizationResult
 *                        └─no source / no token ─► CellularUnavailableException
 *  any OAuth error ─► AuthorizationException      transport failure ─► IOException
 * </pre>
 * Every exception is a fallback signal: the app takes OTP / passkey. Nothing but
 * the backend's {@code /verify} answer ever means "verified".
 *
 * <h2>Timeouts and retries</h2>
 * <table>
 *   <caption>defaults</caption>
 *   <tr><td>bring cellular up (requestNetwork)</td><td>5 s</td><td>then the token path, else fall back</td></tr>
 *   <tr><td>connect / read, per hop</td><td>5 s / 5 s</td><td>one retry on a transport error</td></tr>
 *   <tr><td>redirect hops</td><td>10</td><td>{@code too_many_redirects}</td></tr>
 *   <tr><td>whole call</td><td>15 s</td><td>{@link SocketTimeoutException}</td></tr>
 * </table>
 * Only transport errors are retried. An OAuth error is an answer, not a fault, so
 * it is never retried here.
 *
 * <h2>Privacy</h2>
 * The SDK writes no log at all. Exception messages carry rule names and OAuth
 * error codes only — never the URL, the code, a token, the MSISDN or the IMSI.
 *
 * <h2>Threading</h2>
 * Blocking; call it off the main thread. The SDK starts no thread and keeps no
 * callback registered after it returns. To cancel, interrupt the calling
 * thread: the call ends with an {@link java.io.InterruptedIOException} (or as
 * "no cellular" while it waits for the radio) and the interrupt flag stays set.
 */
public final class NumberVerification {

    /** Supplies the cellular bearer; replaceable for dual-SIM apps and tests. */
    public interface BearerSource {

        /**
         * @return a bearer that satisfies {@code need}; the SDK closes it
         * @throws CellularUnavailableException when there is none
         */
        CellularBearer acquire(CellularRequirement need, long timeoutMs)
                throws CellularUnavailableException;
    }

    private static final Pattern JSON_ERROR = Pattern.compile("\"error\"\\s*:\\s*\"([A-Za-z0-9_.-]{1,64})\"");
    private static final int MAX_BODY = 8 * 1024;
    private static final Charset UTF8 = Charset.forName("UTF-8");

    private final Object context;
    private final CellularRequirement requirement;
    private final BearerSource bearers;
    private final OperatorTokenSource operatorTokens;
    private final long cellularTimeoutMs;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final int maxRedirects;
    private final int transportRetries;
    private final long budgetMs;
    private final boolean allowInsecureHttp;
    private final SdkClock clock;
    private final String expectedIssuer;
    private final java.util.Set<String> allowedRedirectHosts;

    private NumberVerification(Builder b) {
        this.context = b.context;
        this.requirement = b.requirement;
        this.operatorTokens = b.operatorTokens;
        this.cellularTimeoutMs = b.cellularTimeoutMs;
        this.connectTimeoutMs = b.connectTimeoutMs;
        this.readTimeoutMs = b.readTimeoutMs;
        this.maxRedirects = b.maxRedirects;
        this.transportRetries = b.transportRetries;
        this.budgetMs = b.budgetMs;
        this.allowInsecureHttp = b.allowInsecureHttp;
        this.clock = b.clock;
        this.expectedIssuer = b.expectedIssuer;
        this.allowedRedirectHosts = b.allowedRedirectHosts;
        final Object ctx = b.context;
        this.bearers = b.bearers != null ? b.bearers : new BearerSource() {
            @Override
            public CellularBearer acquire(CellularRequirement need, long timeoutMs)
                    throws CellularUnavailableException {
                return CellularNetworkRequest.request(ctx, need, timeoutMs);
            }
        };
    }

    /**
     * @param context an {@code android.content.Context}; typed {@code Object}
     *                because this module compiles without {@code android.jar}
     */
    public static Builder builder(Object context) {
        return new Builder(context);
    }

    /**
     * Runs the authorization request the backend built and returns the code.
     *
     * @param authorizeUrl the full {@code /authorize} URL from the bank backend
     * @return the authorization code, to send to the backend at once
     * @throws IllegalArgumentException     the request breaks a rule in {@link AuthorizeUrl}
     * @throws CellularUnavailableException no cellular bearer and no operator token
     * @throws AuthorizationException       the authorization server refused
     * @throws IOException                  transport failure after retries
     */
    public AuthorizationResult authorize(String authorizeUrl) throws IOException {
        long deadline = clock.monotonicMillis() + budgetMs;
        AuthorizeUrl request = AuthorizeUrl.parse(authorizeUrl, allowInsecureHttp);

        CellularUnavailableException noCellular;
        CellularBearer bearer;
        try {
            // The wait for the radio is part of the whole-call budget, not on top of it.
            bearer = bearers.acquire(requirement, Math.min(cellularTimeoutMs, budgetMs));
            noCellular = null;
        } catch (CellularUnavailableException e) {
            bearer = null;
            noCellular = e;
        }
        if (bearer != null) {
            try {
                return follow(request, request.uri(), bearer,
                        AuthorizationResult.Method.NETWORK, deadline);
            } catch (AuthorizationException denied) {
                // The network could not name the subscriber (CGNAT without a
                // binding, roaming, a tethered laptop). The SIM can still prove
                // it; any other refusal is final.
                if (!"access_denied".equals(denied.error()) || operatorTokens == null
                        || request.hasLoginHint()) {
                    throw denied;
                }
            } finally {
                bearer.close();
            }
        }
        if (operatorTokens == null || request.hasLoginHint()) {
            throw noCellular != null ? noCellular
                    : new CellularUnavailableException(requirement, AccessTech.UNKNOWN);
        }
        String token;
        try {
            token = operatorTokens.fetch();
        } catch (IOException sourceFailed) {
            token = null;
        }
        // The app's source runs on this thread and cannot be interrupted by the
        // SDK (it starts no thread); what it can do is send nothing once the
        // budget is spent while the source was working.
        if (clock.monotonicMillis() >= deadline) {
            throw new SocketTimeoutException("number verification budget exhausted");
        }
        if (token == null || token.trim().isEmpty()) {
            throw noCellular != null ? noCellular
                    : new AuthorizationException("access_denied",
                            "network authentication failed and no operator token is available", 0);
        }
        CellularBearer route = CellularBearer.unbound(context);
        try {
            @SuppressWarnings("deprecation")
            URI withToken = request.withOperatorToken(token);
            return follow(request, withToken, route,
                    AuthorizationResult.Method.OPERATOR_TOKEN, deadline);
        } catch (AuthorizationException refused) {
            // Contract C2: a gateway that no longer takes the device-carried
            // token answers invalid_request. Named apart so the app knows the
            // path is closed rather than its request malformed.
            if ("invalid_request".equals(refused.error())) {
                throw new AuthorizationException(AuthorizationException.OPERATOR_TOKEN_NOT_ACCEPTED,
                        refused.description(), refused.httpStatus());
            }
            throw refused;
        } finally {
            route.close();
        }
    }

    // ---------------------------------------------------------------- redirects

    private AuthorizationResult follow(AuthorizeUrl request, URI start, CellularBearer via,
                                       AuthorizationResult.Method method, long deadline)
            throws IOException {
        URI current = start;
        for (int hop = 0; hop <= maxRedirects; hop++) {
            AuthorizeUrl.requireTransport(current, allowInsecureHttp, "authorization hop");
            Hop answer = get(via, current, deadline);
            if (isRedirect(answer.status)) {
                if (answer.location == null || answer.location.trim().isEmpty()) {
                    throw new AuthorizationException("invalid_response",
                            "redirect without a Location", answer.status);
                }
                URI next;
                try {
                    next = current.resolve(answer.location.trim());
                } catch (IllegalArgumentException malformed) {
                    throw new AuthorizationException("invalid_response",
                            "redirect Location is not a URI", answer.status);
                }
                if (request.isRedirect(next)) {
                    return request.complete(next, method, via.accessTech(), expectedIssuer);
                }
                // Where to go next is the server's choice, not the backend's:
                // a hop the SDK will not load is a refusal (IOException, so the
                // app's fallback catches it), never an IllegalArgumentException.
                if (!AuthorizeUrl.transportAllowed(next, allowInsecureHttp && isHttp(current))
                        || next.getHost() == null) {
                    // The lab switch admits an http first URL and http -> http
                    // hops only: once a chain is on https it never steps down.
                    throw new AuthorizationException("invalid_response",
                            "redirect to a URL that is not https", answer.status);
                }
                if (next.getRawUserInfo() != null) {
                    // RFC 9110 §4.2.4: userinfo in an http(s) URI from an untrusted
                    // source is an error.
                    throw new AuthorizationException("invalid_response",
                            "redirect to a URL with userinfo", answer.status);
                }
                if (allowedRedirectHosts != null
                        && !allowedRedirectHosts.contains(next.getHost().toLowerCase(java.util.Locale.ROOT))) {
                    throw new AuthorizationException("invalid_response",
                            "redirect to a host that is not allowed", answer.status);
                }
                current = next;
                continue;
            }
            throw direct(answer);
        }
        throw new AuthorizationException("too_many_redirects",
                "more than " + maxRedirects + " redirects", 0);
    }

    /** A non-redirect answer: an error document, or a page prompt=none forbids. */
    private static AuthorizationException direct(Hop answer) {
        if (answer.status >= 200 && answer.status < 300) {
            return new AuthorizationException("interaction_required",
                    "the authorization server answered with a page instead of a redirect",
                    answer.status);
        }
        Matcher m = JSON_ERROR.matcher(answer.body == null ? "" : answer.body);
        String error = m.find() ? m.group(1) : (answer.status >= 500 ? "server_error" : "invalid_request");
        return new AuthorizationException(error, null, answer.status);
    }

    private static boolean isHttp(URI uri) {
        return "http".equalsIgnoreCase(uri.getScheme());
    }

    private static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    // ---------------------------------------------------------------- transport

    private static final class Hop {
        final int status;
        final String location;
        final String body;

        Hop(int status, String location, String body) {
            this.status = status;
            this.location = location;
            this.body = body;
        }
    }

    private Hop get(Connector via, URI target, long deadline) throws IOException {
        IOException last = null;
        for (int attempt = 0; attempt <= transportRetries; attempt++) {
            long left = deadline - clock.monotonicMillis();
            if (left <= 0) {
                throw new SocketTimeoutException("number verification budget exhausted");
            }
            if (attempt > 0) {
                pause(Math.min(250L * attempt, left));
            }
            try {
                return once(via, target, deadline);
            } catch (AuthorizationException answer) {
                throw answer;
            } catch (IOException transport) {
                last = transport;
            }
        }
        throw last;
    }

    private Hop once(Connector via, URI target, long deadline) throws IOException {
        URLConnection raw = via.open(target.toURL());
        if (!(raw instanceof HttpURLConnection)) {
            throw new IOException("connector did not return an HTTP connection");
        }
        HttpURLConnection conn = (HttpURLConnection) raw;
        int left = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, deadline - clock.monotonicMillis()));
        try {
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("GET");
            conn.setUseCaches(false);
            conn.setConnectTimeout(Math.min(connectTimeoutMs, left));
            conn.setReadTimeout(Math.min(readTimeoutMs, left));
            conn.setRequestProperty("Accept", "application/json");
            int status = conn.getResponseCode();
            String location = singleLocation(conn, status);
            // A redirect is fully described by its Location; its body is not read.
            String body = isRedirect(status) ? ""
                    : read(status >= 400 ? conn.getErrorStream() : conn.getInputStream(), deadline);
            return new Hop(status, location, body);
        } finally {
            conn.disconnect();
        }
    }

    /**
     * The one Location of an answer. Two Location fields that differ are two
     * answers in one; which one a stack keeps is an accident, so the answer is
     * refused (RFC 9110 §5.3: a field that is not a list is sent once).
     */
    private static String singleLocation(HttpURLConnection conn, int status)
            throws AuthorizationException {
        String found = null;
        Map<String, List<String>> fields = conn.getHeaderFields();
        if (fields != null) {
            for (Map.Entry<String, List<String>> field : fields.entrySet()) {
                if (field.getKey() == null || !"Location".equalsIgnoreCase(field.getKey())
                        || field.getValue() == null) {
                    continue;
                }
                for (String value : field.getValue()) {
                    String v = value == null ? "" : value.trim();
                    if (found == null) {
                        found = v;
                    } else if (!found.equals(v)) {
                        throw new AuthorizationException("invalid_response",
                                "two different Location headers", status);
                    }
                }
            }
        }
        return found != null ? found : conn.getHeaderField("Location");
    }

    /**
     * Reads at most {@link #MAX_BODY} bytes. The read timeout bounds one read,
     * not the body: a server that sends a byte now and then would hold the call
     * for hours, so the whole-call deadline is checked between reads.
     */
    private String read(InputStream in, long deadline) throws SocketTimeoutException {
        if (in == null) {
            return "";
        }
        byte[] buf = new byte[MAX_BODY];
        int total = 0;
        try {
            int n;
            while (total < MAX_BODY && (n = in.read(buf, total, MAX_BODY - total)) > 0) {
                total += n;
                if (clock.monotonicMillis() >= deadline) {
                    throw new SocketTimeoutException("number verification budget exhausted");
                }
            }
            return new String(buf, 0, total, UTF8);
        } catch (SocketTimeoutException tooSlow) {
            if (clock.monotonicMillis() >= deadline) {
                throw new SocketTimeoutException("number verification budget exhausted");
            }
            return new String(buf, 0, total, UTF8);
        } catch (IOException unreadable) {
            return "";
        } finally {
            try {
                in.close();
            } catch (IOException ignored) {
                // drained as far as it goes
            }
        }
    }

    /**
     * Waits before a retry. An interrupt is the only way an app can cancel this
     * blocking call, so it ends the call instead of being swallowed into one
     * more attempt; the flag stays set for the caller.
     */
    private static void pause(long ms) throws InterruptedIOException {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("number verification interrupted");
        }
    }

    // ------------------------------------------------------------------ builder

    /** Configuration; every default is the production one. */
    public static final class Builder {

        private final Object context;
        private CellularRequirement requirement = CellularRequirement.CELLULAR;
        private BearerSource bearers;
        private OperatorTokenSource operatorTokens;
        private long cellularTimeoutMs = 5000L;
        private int connectTimeoutMs = 5000;
        private int readTimeoutMs = 5000;
        private int maxRedirects = 10;
        private int transportRetries = 1;
        private long budgetMs = 15000L;
        private boolean allowInsecureHttp;
        private SdkClock clock = SdkClock.SYSTEM;
        private String expectedIssuer;
        private java.util.Set<String> allowedRedirectHosts;

        private Builder(Object context) {
            this.context = context;
        }

        /** Which cellular bearer is acceptable; default {@link CellularRequirement#CELLULAR}. */
        public Builder requirement(CellularRequirement value) {
            this.requirement = value == null ? CellularRequirement.CELLULAR : value;
            return this;
        }

        /**
         * Source of the SIM-based token for the Wi-Fi path; null disables that path.
         *
         * @deprecated the device-carried operator token
         * ({@code login_hint=operatortoken:} on {@code /authorize}) puts a
         * credential into a URL and is not a CAMARA NV r4.2 form. Have the bank
         * backend present the token instead — CIBA {@code login_hint} or the JWT
         * bearer grant ({@code sdk/bank-backend}). A gateway that refuses it is
         * reported as {@link AuthorizationException#OPERATOR_TOKEN_NOT_ACCEPTED}.
         * Behaviour is unchanged otherwise.
         */
        @Deprecated
        public Builder operatorTokens(OperatorTokenSource value) {
            this.operatorTokens = value;
            return this;
        }

        /**
         * Replaces {@code requestNetwork()} — for a dual-SIM app that requests the
         * network of a chosen subscription itself and wraps it with
         * {@link CellularBearer#fromNetwork(Object, AccessTech)}.
         */
        public Builder bearerSource(BearerSource value) {
            this.bearers = value;
            return this;
        }

        public Builder cellularTimeoutMs(long value) {
            this.cellularTimeoutMs = positive(value, "cellularTimeoutMs");
            return this;
        }

        public Builder connectTimeoutMs(int value) {
            this.connectTimeoutMs = (int) positive(value, "connectTimeoutMs");
            return this;
        }

        public Builder readTimeoutMs(int value) {
            this.readTimeoutMs = (int) positive(value, "readTimeoutMs");
            return this;
        }

        public Builder maxRedirects(int value) {
            if (value < 0 || value > 20) {
                throw new IllegalArgumentException("maxRedirects must be 0..20");
            }
            this.maxRedirects = value;
            return this;
        }

        /** Retries per hop on a transport error; 0..3, default 1. */
        public Builder transportRetries(int value) {
            if (value < 0 || value > 3) {
                throw new IllegalArgumentException("transportRetries must be 0..3");
            }
            this.transportRetries = value;
            return this;
        }

        public Builder budgetMs(long value) {
            this.budgetMs = positive(value, "budgetMs");
            return this;
        }

        /** Accepts {@code http://} hops. Lab only — never in a release build. */
        public Builder allowInsecureHttpForLab(boolean value) {
            this.allowInsecureHttp = value;
            return this;
        }

        /**
         * The authorization server's issuer identifier, byte for byte the
         * {@code issuer} of its discovery document. When set, the callback
         * (success and error) must carry an {@code iss} parameter equal to it
         * (RFC 9207 §2.4, simple string comparison); a missing or different
         * {@code iss} is refused as {@link AuthorizationException#INVALID_ISSUER}
         * and the code is never returned. When not set, an {@code iss} on the
         * callback is ignored. Null or blank unsets it.
         */
        public Builder expectedIssuer(String value) {
            this.expectedIssuer = value == null || value.trim().isEmpty() ? null : value;
            return this;
        }

        /**
         * Hosts a redirect hop may go to; no default. When set, every
         * {@code Location} the SDK would load must name one of them (exact host,
         * letter case ignored), else the answer is refused as
         * {@code invalid_response} and the hop is not loaded. The callback
         * ({@code redirect_uri}) is never loaded, so it need not be listed.
         * Null or empty: any host, as before.
         */
        public Builder allowedRedirectHosts(String... hosts) {
            if (hosts == null || hosts.length == 0) {
                this.allowedRedirectHosts = null;
                return this;
            }
            java.util.Set<String> set = new java.util.HashSet<String>();
            for (String h : hosts) {
                if (h == null || h.trim().isEmpty()) {
                    throw new IllegalArgumentException("allowedRedirectHosts holds an empty host");
                }
                set.add(h.trim().toLowerCase(java.util.Locale.ROOT));
            }
            this.allowedRedirectHosts = java.util.Collections.unmodifiableSet(set);
            return this;
        }

        /** Test seam: the clocks the budget is measured on. */
        Builder clock(SdkClock value) {
            this.clock = value == null ? SdkClock.SYSTEM : value;
            return this;
        }

        public NumberVerification build() {
            return new NumberVerification(this);
        }

        private static long positive(long value, String name) {
            if (value <= 0) {
                throw new IllegalArgumentException(name + " must be positive");
            }
            return value;
        }
    }
}
