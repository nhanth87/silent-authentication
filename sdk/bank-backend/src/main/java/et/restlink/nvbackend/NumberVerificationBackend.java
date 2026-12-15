/*
 * CAMARA NV v2 bank backend SDK — Restlink (Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.nvbackend;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * The customer-backend half of CAMARA Number Verification v2: everything the bank's
 * server does, and nothing the device should.
 *
 * <pre>
 *  1  start(userSession)   → /authorize URL (PKCE S256, state, nonce, prompt=none)
 *                             the verifier/nonce/session stay here (PendingAuthorizations)
 *  2  device SDK            runs the URL over cellular → code (+ state)
 *  3  complete(code, state) → take(state) once ─► POST /token
 *                             authorization_code + code_verifier + private_key_jwt [+ DPoP]
 *  4  verify(token, number) → POST /number-verification/v2/verify   {devicePhoneNumberVerified}
 *     devicePhoneNumber(t)  → GET  /number-verification/v2/device-phone-number
 *     (withNumberVerification(NvApiVersion.V1) → the same calls on /number-verification/v1)
 *     simSwapCheck(t, h)    → POST /sim-swap/v2/check {maxAge}              {swapped}
 *     simSwapRetrieveDate(t)→ POST /sim-swap/v2/retrieve-date               {latestSimChange}
 *  5  fraud signals, usually with a 2-legged clientCredentials token and the number:
 *     deviceSwapCheck(t, n, h)          → POST /device-swap/v1/check                 {swapped}
 *     deviceSwapRetrieveDate(t, n)      → POST /device-swap/v1/retrieve-date         {latestDeviceChange}
 *     unconditionalForwardingActive(t,n)→ POST /call-forwarding-signal/v0.5/check-unconditional-forwarding
 *     callForwardings(t, n)             → POST /call-forwarding-signal/v0.5/retrieve-forwardings
 *     numberRecycled(t, n, date)        → POST /number-recycling/v0.3/check          {phoneNumberRecycled}
 *     kycTenure(t, n, date)             → POST /kyc-tenure/v0.3/check-tenure         {tenureDateCheck}
 *     riskSignals(n, simH, deviceH)     → the three login checks, one token each; null = unknown
 *     locationRetrieve(t, n, maxAge)    → POST /location-retrieval/v1/retrieve       {lastLocationTime, area}
 *     locationVerify(t, n, circle, age) → POST /location-verification/v3/verify      TRUE | FALSE | PARTIAL
 *     kycAgeVerify(t, n, age, identity) → POST /kyc-age-verification/v0.3/verify     {ageCheck}
 *  alt  ciba(loginHint)     → /bc-authorize + poll /token  (operatortoken:, ipport:, tel:)
 *  alt  jwtBearer(subject)  → /token grant_type=jwt-bearer  (operatortoken:, tel:)
 *  alt  verifyWithOperatorToken(tk, number) → jwtBearer(operatortoken:tk) + verify
 *                             TRUE/FALSE, or null = token unusable (device falls back)
 * </pre>
 *
 * <h2>Fail-closed rules</h2>
 * <ul>
 *   <li>A state is redeemed once: a replayed or unknown state never reaches /token.</li>
 *   <li>A DPoP-capable backend that asked for DPoP and received a Bearer token keeps
 *       it as Bearer (CAMARA: the provider may not support DPoP); one that is
 *       registered as DPoP-bound gets an error from the provider instead.</li>
 *   <li>{@code devicePhoneNumberVerified} is true only when the answer says exactly
 *       {@code true}; anything else is false or an exception.</li>
 *   <li>No token, code, verifier or phone number is ever logged (this class logs nothing).</li>
 * </ul>
 */
public final class NumberVerificationBackend {

    public static final String SCOPE_VERIFY = "number-verification:verify";
    public static final String SCOPE_DEVICE_PHONE_NUMBER = "number-verification:device-phone-number:read";
    public static final String SCOPE_SIM_SWAP_CHECK = "sim-swap:check";
    public static final String SCOPE_SIM_SWAP_RETRIEVE_DATE = "sim-swap:retrieve-date";
    /** CAMARA SIM Swap v2 {@code maxAge} upper bound, in hours. */
    public static final int SIM_SWAP_MAX_AGE_LIMIT = 2400;
    public static final String SCOPE_DEVICE_SWAP_CHECK = "device-swap:check";
    public static final String SCOPE_DEVICE_SWAP_RETRIEVE_DATE = "device-swap:retrieve-date";
    public static final String SCOPE_UNCONDITIONAL_FORWARDING_CHECK =
            "call-forwarding-signal:unconditional-forwarding:check";
    public static final String SCOPE_FORWARDINGS_RETRIEVE = "call-forwarding-signal:forwardings:retrieve";
    public static final String SCOPE_NUMBER_RECYCLING_CHECK = "number-recycling:check";
    public static final String SCOPE_KYC_TENURE_CHECK = "kyc-tenure:check-tenure";
    public static final String SCOPE_LOCATION_RETRIEVE = "location-retrieval:read";
    public static final String SCOPE_LOCATION_VERIFY = "location-verification:verify";
    public static final String SCOPE_KYC_AGE_VERIFY = "kyc-age-verification:verify";
    static final String CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    static final String JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    static final String CIBA_GRANT = "urn:openid:params:grant-type:ciba";

    /**
     * Where the operator's endpoints are, and who the bank is.
     *
     * @param apiKey the bank's tenant key, sent as {@code X-Api-Key} on every CAMARA API call
     *               ({@code /verify}, {@code /device-phone-number}, {@code /sim-swap}) and never to
     *               the OAuth endpoints. A gateway that bills per tenant (Restlink
     *               {@code sas.security.enforce-api-keys=true}, the production setting) answers
     *               {@code 401} without it. Null sends none.
     */
    public record Config(String authorizationEndpoint, String tokenEndpoint, String backchannelEndpoint,
                         String apiRoot, String clientId, String redirectUri, String purpose,
                         Jose clientKey, Jose dpopKey, Duration timeout, String apiKey) {

        /** Without a tenant key (a gateway that does not bill per tenant). */
        public Config(String authorizationEndpoint, String tokenEndpoint, String backchannelEndpoint,
                      String apiRoot, String clientId, String redirectUri, String purpose,
                      Jose clientKey, Jose dpopKey, Duration timeout) {
            this(authorizationEndpoint, tokenEndpoint, backchannelEndpoint, apiRoot, clientId, redirectUri,
                    purpose, clientKey, dpopKey, timeout, null);
        }

        public Config {
            Objects.requireNonNull(authorizationEndpoint, "authorizationEndpoint");
            Objects.requireNonNull(tokenEndpoint, "tokenEndpoint");
            Objects.requireNonNull(apiRoot, "apiRoot");
            Objects.requireNonNull(clientId, "clientId");
            Objects.requireNonNull(redirectUri, "redirectUri");
            purpose = purpose == null ? "dpv:FraudPreventionAndDetection" : purpose;
            timeout = timeout == null ? Duration.ofSeconds(5) : timeout;
        }
    }

    /** What the backend hands the device: the URL to run. The state is for the bank's own bookkeeping. */
    public record Started(String authorizeUrl, String state) {}

    /** A redeemed authorization: the token and the bank user session that started it. */
    public record Completed(AccessToken token, String userSession) {}

    /**
     * {@code latestSimChange} is null when the provider reports no change it knows of;
     * {@code monitoredPeriod} (days the provider keeps SIM-change history) is null when not sent.
     */
    public record SimSwapDate(Instant latestSimChange, Integer monitoredPeriod) {}

    /**
     * {@code latestDeviceChange} is the instant of the latest device swap, or null; with a
     * null date, {@code monitoredPeriod} = N reads "no device change in the last N days".
     */
    public record DeviceSwapDate(Instant latestDeviceChange, Integer monitoredPeriod) {}

    /** KYC Tenure answer; {@code contractType} is PAYG, PAYM, Business or null. */
    public record Tenure(boolean tenureDateCheck, String contractType) {}

    /**
     * The three login-time fraud signals. Each is TRUE, FALSE, or null when the provider could
     * not answer (404, any other error, no evidence): null is never "all clear".
     */
    public record RiskSignals(Boolean simSwapped, Boolean deviceSwapped, Boolean unconditionalForwarding) {

        /** A signal is up: hold the login (step up, or refuse a transfer). */
        public boolean anyRaised() {
            return Boolean.TRUE.equals(simSwapped) || Boolean.TRUE.equals(deviceSwapped)
                    || Boolean.TRUE.equals(unconditionalForwarding);
        }

        /** Every signal answered FALSE: the only state that may skip a step-up. */
        public boolean allClear() {
            return Boolean.FALSE.equals(simSwapped) && Boolean.FALSE.equals(deviceSwapped)
                    && Boolean.FALSE.equals(unconditionalForwarding);
        }
    }

    /**
     * Which Number Verification release {@link #verify}, {@link #verifyHashed} and
     * {@link #devicePhoneNumber} call. V2 (2.1.x, ICM r3.3) is the default; V1 (1.0.0,
     * ICM r0.2.1) is for an operator that exposes only that release. The request and the
     * answer bodies are the same in both; v1 reports a token bound to no number as
     * {@code 403 INVALID_TOKEN_CONTEXT}.
     */
    public enum NvApiVersion {
        V1("/number-verification/v1"),
        V2("/number-verification/v2");

        private final String basePath;

        NvApiVersion(String basePath) {
            this.basePath = basePath;
        }

        public String basePath() {
            return basePath;
        }
    }

    /** A circle: centre in degrees, radius in metres. */
    public record Circle(double latitude, double longitude, double radius) {}

    /** Device Location Retrieval answer: where the network locates the device, and since when. */
    public record DeviceLocation(Instant lastLocationTime, Circle area) {}

    /**
     * Device Location Verification answer: {@code result} is exactly TRUE, FALSE or PARTIAL;
     * {@code matchRate} (1..99) only with PARTIAL.
     */
    public record LocationVerification(String result, Integer matchRate, Instant lastLocationTime) {}

    /** What the bank already knows about the contract holder; every field is optional. */
    public record KycIdentity(String idDocument, String name, String givenName, String familyName,
                              String middleNames, String familyNameAtBirth, LocalDate birthdate, String email) {
        public static KycIdentity none() {
            return new KycIdentity(null, null, null, null, null, null, null, null);
        }
    }

    /**
     * KYC Age Verification answer. {@code ageCheck} is "true", "false" or "not_available" (never a
     * boolean: not_available is not "false"); the other fields are null when the operator did
     * not send them.
     */
    public record AgeCheck(String ageCheck, Boolean verifiedStatus, Integer identityMatchScore,
                           String contentLock, String parentalControl) {

        /** True only for an explicit "true": the holder is of age. */
        public boolean ofAge() {
            return "true".equals(ageCheck);
        }
    }

    private final Config config;
    private final PendingAuthorizations pending;
    private final HttpClient http;
    private final NvApiVersion nvVersion;

    public NumberVerificationBackend(Config config, PendingAuthorizations pending, HttpClient http) {
        this(config, pending, http, NvApiVersion.V2);
    }

    private NumberVerificationBackend(Config config, PendingAuthorizations pending, HttpClient http,
                                      NvApiVersion nvVersion) {
        this.config = Objects.requireNonNull(config);
        this.pending = Objects.requireNonNull(pending);
        this.http = http != null ? http : HttpClient.newBuilder().connectTimeout(config.timeout())
                .followRedirects(HttpClient.Redirect.NEVER).build();
        this.nvVersion = Objects.requireNonNull(nvVersion, "nvVersion");
    }

    /**
     * The same backend (configuration, pending authorizations, HTTP client) calling the
     * given Number Verification release. Tokens and the OAuth flows are not version-bound.
     */
    public NumberVerificationBackend withNumberVerification(NvApiVersion version) {
        return version == nvVersion ? this : new NumberVerificationBackend(config, pending, http, version);
    }

    public NvApiVersion numberVerificationVersion() {
        return nvVersion;
    }

    public NumberVerificationBackend(Config config) {
        this(config, new PendingAuthorizations(), null);
    }

    // -------------------------------------------------------------- 3-legged

    /**
     * Step 1. {@code loginHint} is optional ({@code operatortoken:…} when the app already
     * holds a TS.43 token). Scopes default to {@code openid} + purpose + verify.
     */
    public Started start(String userSession, String loginHint, String... scopes) {
        String verifier = Jose.random(32);
        String state = Jose.random(24);
        String nonce = Jose.random(16);
        pending.put(new PendingAuthorizations.Pending(state, verifier, nonce, userSession, pending.now()));
        String scope = "openid " + config.purpose() + " "
                + (scopes.length == 0 ? SCOPE_VERIFY : String.join(" ", scopes));
        Map<String, String> q = new LinkedHashMap<>();
        q.put("response_type", "code");
        q.put("client_id", config.clientId());
        q.put("redirect_uri", config.redirectUri());
        q.put("scope", scope);
        q.put("state", state);
        q.put("nonce", nonce);
        q.put("code_challenge", Jose.s256(verifier));
        q.put("code_challenge_method", "S256");
        q.put("prompt", "none");
        if (loginHint != null && !loginHint.isBlank()) {
            q.put("login_hint", loginHint);
        }
        return new Started(config.authorizationEndpoint() + "?" + form(q), state);
    }

    /**
     * Step 3: redeem the code the device returned. The state must be one this backend
     * issued and has not redeemed, which is the CSRF and replay check.
     *
     * @throws NvApiException {@code invalid_state} for an unknown / replayed / expired state,
     *                        or the token endpoint's OAuth error
     */
    public Completed complete(String code, String state) throws IOException, InterruptedException {
        PendingAuthorizations.Pending p = pending.take(state).orElseThrow(() ->
                new NvApiException(400, "invalid_state", "state is unknown, expired or already used"));
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", config.redirectUri());
        form.put("code_verifier", p.codeVerifier());
        return new Completed(token(form), p.userSession());
    }

    // -------------------------------------------------------------- CIBA / JWT bearer

    /**
     * CIBA poll mode with a CAMARA login hint ({@code operatortoken:…}, {@code ipport:…},
     * {@code tel:+…}). Polls at the interval the provider asks for, up to its expiry.
     */
    public AccessToken ciba(String loginHint, String scope) throws IOException, InterruptedException {
        if (config.backchannelEndpoint() == null) {
            throw new IllegalStateException("no backchannel endpoint configured");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("login_hint", loginHint);
        form.put("scope", config.purpose() + " " + scope);
        clientAuth(form, config.backchannelEndpoint());
        HttpResponse<String> r = send(HttpRequest.newBuilder(URI.create(config.backchannelEndpoint()))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(form))));
        Map<String, String> body = json(r);
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), body);
        }
        String authReqId = body.get("auth_req_id");
        long interval = Math.max(1, parseLong(body.get("interval"), 2));
        long deadline = System.currentTimeMillis() + 1000L * parseLong(body.get("expires_in"), 120);
        while (true) {
            Map<String, String> poll = new LinkedHashMap<>();
            poll.put("grant_type", CIBA_GRANT);
            poll.put("auth_req_id", authReqId);
            try {
                return token(poll);
            } catch (NvApiException e) {
                boolean wait = "authorization_pending".equals(e.code()) || "slow_down".equals(e.code());
                if (!wait || System.currentTimeMillis() > deadline) {
                    throw e;
                }
                Thread.sleep(1000L * interval * ("slow_down".equals(e.code()) ? 2 : 1));
            }
        }
    }

    /** JWT bearer grant: the assertion names the user ({@code operatortoken:…} or {@code tel:+…}). */
    public AccessToken jwtBearer(String subject, String scope) throws IOException, InterruptedException {
        if (config.clientKey() == null) {
            throw new IllegalStateException("the JWT bearer grant needs a client key");
        }
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", JWT_BEARER_GRANT);
        form.put("assertion", config.clientKey().grantAssertion(config.clientId(), config.tokenEndpoint(),
                subject, config.purpose() + " " + scope));
        return token(form, false);
    }

    /**
     * SIM-based Number Verification with an operator token the device obtained (GSMA TS.43
     * temporary token) and sent to this backend: the JWT bearer grant with
     * {@code sub=operatortoken:<token>} ({@link #jwtBearer(String, String)}), then
     * {@code POST /verify} with {@code phoneNumber}.
     *
     * <p>Answer to relay to the device SDK's {@code SilentLogin} adapter:</p>
     * <ul>
     *   <li>{@code TRUE} / {@code FALSE} — the verdict. A usable token for another number is
     *       {@code FALSE}: the device must not retry the network path for it.</li>
     *   <li>{@code null} — the token is unusable: the token endpoint refused the grant with a
     *       4xx OAuth error. An invalid grant assertion is answered {@code invalid_grant}
     *       (RFC 7523 §3.1); the Restlink gateway uses it for an unknown, expired or spent
     *       operator token. The device then falls back to network-based verification.</li>
     * </ul>
     * A 5xx or malformed token answer, a refused {@code /verify} and a transport failure are
     * thrown, never turned into null: the gateway is the same on both paths.
     *
     * @throws IllegalArgumentException a blank token or phone number (nothing is sent)
     * @throws NvApiException           the gateway faulted, or {@code /verify} refused
     */
    public Boolean verifyWithOperatorToken(String operatorToken, String phoneNumber)
            throws IOException, InterruptedException {
        if (operatorToken == null || operatorToken.isBlank()) {
            throw new IllegalArgumentException("operator token is empty");
        }
        if (phoneNumber == null || phoneNumber.isBlank()) {
            throw new IllegalArgumentException("phone number is empty");
        }
        AccessToken token;
        try {
            token = jwtBearer("operatortoken:" + operatorToken, SCOPE_VERIFY);
        } catch (NvApiException refused) {
            if (refused.status() >= 400 && refused.status() < 500) {
                return null;
            }
            throw refused;
        }
        return verify(token, phoneNumber);
    }

    /**
     * Client credentials grant (RFC 6749 §4.4) with {@code private_key_jwt}: a 2-legged token
     * that names no user. SIM Swap v2.2.0 takes one when the backend sends {@code phoneNumber}
     * in the body ({@link #simSwapCheck(AccessToken, String, int)},
     * {@link #simSwapRetrieveDate(AccessToken, String)}). Number Verification needs a 3-legged
     * token instead: an authorization code from the device, CIBA or the JWT bearer grant.
     */
    public AccessToken clientCredentials(String scope) throws IOException, InterruptedException {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "client_credentials");
        form.put("scope", config.purpose() + " " + scope);
        return token(form);
    }

    // -------------------------------------------------------------- the NV API

    /** {@code POST /verify} with the plain E.164 number. */
    public boolean verify(AccessToken token, String phoneNumber) throws IOException, InterruptedException {
        return verifyBody(token, "{\"phoneNumber\":\"" + FlatJson.escape(phoneNumber) + "\"}");
    }

    /** {@code POST /verify} with {@code hashedPhoneNumber} = SHA-256 hex of the E.164 number. */
    public boolean verifyHashed(AccessToken token, String phoneNumber) throws IOException, InterruptedException {
        return verifyBody(token, "{\"hashedPhoneNumber\":\"" + hashPhoneNumber(phoneNumber) + "\"}");
    }

    /** {@code GET /device-phone-number}: the number the token was issued for. */
    public String devicePhoneNumber(AccessToken token) throws IOException, InterruptedException {
        String url = config.apiRoot() + nvVersion.basePath() + "/device-phone-number";
        HttpResponse<String> r = send(authorized(HttpRequest.newBuilder(URI.create(url)), token, "GET", url).GET());
        Map<String, String> body = json(r);
        if (r.statusCode() != 200 || body.get("devicePhoneNumber") == null) {
            throw NvApiException.of(r.statusCode(), body);
        }
        return body.get("devicePhoneNumber");
    }

    // -------------------------------------------------------------- the SIM Swap API

    /**
     * {@code POST /sim-swap/v2/check {maxAge}}: true when the SIM changed within the last
     * {@code maxAgeHours} hours (1 to 2400). Use the token of a login whose scopes included
     * {@link #SCOPE_SIM_SWAP_CHECK}; the number is the one the token was issued for.
     */
    public boolean simSwapCheck(AccessToken token, int maxAgeHours) throws IOException, InterruptedException {
        return simSwapCheck(token, null, maxAgeHours);
    }

    /**
     * As {@link #simSwapCheck(AccessToken, int)}, with an explicit E.164 {@code phoneNumber}
     * for a token that carries no user (2-legged). A 3-legged token plus a number is
     * refused by the provider ({@code 422 UNNECESSARY_IDENTIFIER}).
     *
     * @throws NvApiException the CAMARA error, or {@code invalid_response} when the answer
     *                        has no {@code swapped} boolean (never read as "not swapped")
     */
    public boolean simSwapCheck(AccessToken token, String phoneNumber, int maxAgeHours)
            throws IOException, InterruptedException {
        if (maxAgeHours < 1 || maxAgeHours > SIM_SWAP_MAX_AGE_LIMIT) {
            throw new IllegalArgumentException("maxAge must be between 1 and " + SIM_SWAP_MAX_AGE_LIMIT + " hours");
        }
        Map<String, String> answer = simSwapCall(token, "check", phoneNumber, "\"maxAge\":" + maxAgeHours);
        String swapped = answer.get("swapped");
        if (!"true".equals(swapped) && !"false".equals(swapped)) {
            throw new NvApiException(200, "invalid_response", "no swapped boolean");
        }
        return "true".equals(swapped);
    }

    /**
     * {@code POST /sim-swap/v2/retrieve-date}: when the SIM last changed. Use the token of a
     * login whose scopes included {@link #SCOPE_SIM_SWAP_RETRIEVE_DATE}; {@code phoneNumber}
     * only for a 2-legged token, otherwise null.
     *
     * @throws NvApiException the CAMARA error, or {@code invalid_response} for a date that is
     *                        not RFC 3339 with an offset
     */
    public SimSwapDate simSwapRetrieveDate(AccessToken token, String phoneNumber)
            throws IOException, InterruptedException {
        Map<String, String> answer = simSwapCall(token, "retrieve-date", phoneNumber, null);
        String latest = answer.get("latestSimChange");
        String monitored = answer.get("monitoredPeriod");
        try {
            return new SimSwapDate(latest == null ? null : OffsetDateTime.parse(latest).toInstant(),
                    monitored == null ? null : Integer.valueOf(monitored));
        } catch (DateTimeParseException | NumberFormatException e) {
            throw new NvApiException(200, "invalid_response", "latestSimChange or monitoredPeriod malformed");
        }
    }

    private Map<String, String> simSwapCall(AccessToken token, String operation, String phoneNumber, String extra)
            throws IOException, InterruptedException {
        return camaraCall(token, "/sim-swap/v2/" + operation, phoneNumber, extra);
    }

    // -------------------------------------------------------------- Device Swap 1.1.0

    /** {@code POST /device-swap/v1/check} with the number the 3-legged token names. */
    public boolean deviceSwapCheck(AccessToken token, int maxAgeHours) throws IOException, InterruptedException {
        return deviceSwapCheck(token, null, maxAgeHours);
    }

    /**
     * {@code POST /device-swap/v1/check {maxAge}}: true when the phone (IMEI, software version
     * aside) behind the number changed within the last {@code maxAgeHours} hours (1 to 2400).
     * {@code phoneNumber} only with a 2-legged token, otherwise null.
     *
     * @throws NvApiException the CAMARA error ({@code IDENTIFIER_NOT_FOUND} also when the
     *                        provider's history does not cover the window), or
     *                        {@code invalid_response}: never read as "not swapped"
     */
    public boolean deviceSwapCheck(AccessToken token, String phoneNumber, int maxAgeHours)
            throws IOException, InterruptedException {
        if (maxAgeHours < 1 || maxAgeHours > SIM_SWAP_MAX_AGE_LIMIT) {
            throw new IllegalArgumentException("maxAge must be between 1 and " + SIM_SWAP_MAX_AGE_LIMIT + " hours");
        }
        return bool(camaraCall(token, "/device-swap/v1/check", phoneNumber, "\"maxAge\":" + maxAgeHours),
                "swapped");
    }

    /** {@code POST /device-swap/v1/retrieve-date}: when the device last changed. */
    public DeviceSwapDate deviceSwapRetrieveDate(AccessToken token, String phoneNumber)
            throws IOException, InterruptedException {
        Map<String, String> answer = camaraCall(token, "/device-swap/v1/retrieve-date", phoneNumber, null);
        String latest = answer.get("latestDeviceChange");
        String monitored = answer.get("monitoredPeriod");
        try {
            return new DeviceSwapDate(latest == null ? null : OffsetDateTime.parse(latest).toInstant(),
                    monitored == null ? null : Integer.valueOf(monitored));
        } catch (DateTimeParseException | NumberFormatException e) {
            throw new NvApiException(200, "invalid_response", "latestDeviceChange or monitoredPeriod malformed");
        }
    }

    // -------------------------------------------------------------- Call Forwarding Signal 0.5.0

    /**
     * {@code POST /call-forwarding-signal/v0.5/check-unconditional-forwarding}: true when every
     * call to the number is forwarded elsewhere, so a voice or SMS code would not reach the
     * customer's phone.
     */
    public boolean unconditionalForwardingActive(AccessToken token, String phoneNumber)
            throws IOException, InterruptedException {
        return bool(camaraCall(token, "/call-forwarding-signal/v0.5/check-unconditional-forwarding", phoneNumber,
                null), "active");
    }

    /**
     * {@code POST /call-forwarding-signal/v0.5/retrieve-forwardings}: the active services
     * ({@code unconditional}, {@code conditional_busy}, {@code conditional_not_reachable},
     * {@code conditional_no_answer}) or {@code ["inactive"]}.
     */
    public List<String> callForwardings(AccessToken token, String phoneNumber)
            throws IOException, InterruptedException {
        HttpResponse<String> r = camaraPost(token, "/call-forwarding-signal/v0.5/retrieve-forwardings", phoneNumber,
                null);
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), json(r));
        }
        List<String> out = stringArray(r.body());
        if (out == null || out.isEmpty()) {
            throw new NvApiException(200, "invalid_response", "not a list of forwarding services");
        }
        return out;
    }

    // -------------------------------------------------------------- Number Recycling 0.3.0, KYC Tenure 0.3.0

    /**
     * {@code POST /number-recycling/v0.3/check}: true when the number passed to another contract
     * holder after {@code specifiedDate} (e.g. the day the bank last verified the customer's
     * number). A date outside the provider's window is {@code OUT_OF_RANGE}.
     */
    public boolean numberRecycled(AccessToken token, String phoneNumber, LocalDate specifiedDate)
            throws IOException, InterruptedException {
        Objects.requireNonNull(specifiedDate, "specifiedDate");
        return bool(camaraCall(token, "/number-recycling/v0.3/check", phoneNumber,
                "\"specifiedDate\":\"" + specifiedDate + "\""), "phoneNumberRecycled");
    }

    /**
     * {@code POST /kyc-tenure/v0.3/check-tenure}: whether the number has been continuously
     * subscribed since {@code tenureDate}.
     */
    public Tenure kycTenure(AccessToken token, String phoneNumber, LocalDate tenureDate)
            throws IOException, InterruptedException {
        Objects.requireNonNull(tenureDate, "tenureDate");
        Map<String, String> answer = camaraCall(token, "/kyc-tenure/v0.3/check-tenure", phoneNumber,
                "\"tenureDate\":\"" + tenureDate + "\"");
        return new Tenure(bool(answer, "tenureDateCheck"), answer.get("contractType"));
    }

    // -------------------------------------------------------------- the login-time bundle

    /**
     * SIM Swap {@code /check}, Device Swap {@code /check} and the unconditional-forwarding
     * check for one number the bank already trusts (for example the one Number Verification
     * just confirmed), each with its own 2-legged {@link #clientCredentials} token (a token
     * serves one call). A check the provider cannot answer is null, never FALSE.
     *
     * @param simSwapHours    SIM Swap window; 24 to 72 is the usual gate for login and payments
     * @param deviceSwapHours Device Swap window, same range
     */
    public RiskSignals riskSignals(String phoneNumber, int simSwapHours, int deviceSwapHours)
            throws InterruptedException {
        Boolean sim = signal(() -> simSwapCheck(clientCredentials(SCOPE_SIM_SWAP_CHECK), phoneNumber, simSwapHours));
        Boolean device = signal(() -> deviceSwapCheck(clientCredentials(SCOPE_DEVICE_SWAP_CHECK), phoneNumber,
                deviceSwapHours));
        Boolean forwarding = signal(() -> unconditionalForwardingActive(
                clientCredentials(SCOPE_UNCONDITIONAL_FORWARDING_CHECK), phoneNumber));
        return new RiskSignals(sim, device, forwarding);
    }

    private interface Check {
        boolean run() throws IOException, InterruptedException;
    }

    private static Boolean signal(Check check) throws InterruptedException {
        try {
            return check.run();
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static boolean bool(Map<String, String> answer, String field) {
        String v = answer.get(field);
        if (!"true".equals(v) && !"false".equals(v)) {
            throw new NvApiException(200, "invalid_response", "no " + field + " boolean");
        }
        return "true".equals(v);
    }

    /** A JSON array of plain strings; null when the text is anything else. */
    static List<String> stringArray(String json) {
        if (json == null) {
            return null;
        }
        String t = json.strip();
        if (t.length() < 2 || t.charAt(0) != '[' || t.charAt(t.length() - 1) != ']') {
            return null;
        }
        String inner = t.substring(1, t.length() - 1).strip();
        List<String> out = new java.util.ArrayList<>();
        if (inner.isEmpty()) {
            return out;
        }
        java.util.regex.Pattern item = java.util.regex.Pattern.compile("\\s*\"([a-z_]+)\"\\s*");
        for (String part : inner.split(",", -1)) {
            java.util.regex.Matcher m = item.matcher(part);
            if (!m.matches()) {
                return null;
            }
            out.add(m.group(1));
        }
        return List.copyOf(out);
    }

    private Map<String, String> camaraCall(AccessToken token, String path, String phoneNumber, String extra)
            throws IOException, InterruptedException {
        HttpResponse<String> r = camaraPost(token, path, phoneNumber, extra);
        Map<String, String> answer = json(r);
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), answer);
        }
        return answer;
    }

    private HttpResponse<String> camaraPost(AccessToken token, String path, String phoneNumber, String extra)
            throws IOException, InterruptedException {
        String url = config.apiRoot() + path;
        StringBuilder body = new StringBuilder("{");
        if (phoneNumber != null) {
            body.append("\"phoneNumber\":\"").append(FlatJson.escape(phoneNumber)).append('"');
        }
        if (extra != null) {
            body.append(body.length() > 1 ? "," : "").append(extra);
        }
        return send(authorized(HttpRequest.newBuilder(URI.create(url)), token, "POST", url)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.append('}').toString())));
    }

    /** CAMARA {@code hashedPhoneNumber}: lower-case hex SHA-256 of the E.164 string ({@code +} included). */
    public static String hashPhoneNumber(String e164) {
        return HexFormat.of().formatHex(Jose.sha256(e164.getBytes(StandardCharsets.UTF_8)));
    }

    private boolean verifyBody(AccessToken token, String body) throws IOException, InterruptedException {
        String url = config.apiRoot() + nvVersion.basePath() + "/verify";
        HttpResponse<String> r = send(authorized(HttpRequest.newBuilder(URI.create(url)), token, "POST", url)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)));
        Map<String, String> answer = json(r);
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), answer);
        }
        String verified = answer.get("devicePhoneNumberVerified");
        if (!"true".equals(verified) && !"false".equals(verified)) {
            throw new NvApiException(r.statusCode(), "invalid_response", "no devicePhoneNumberVerified boolean");
        }
        return "true".equals(verified);
    }

    // -------------------------------------------------------------- location + KYC age

    /**
     * {@code POST /location-retrieval/v1/retrieve}: where the network locates the device. With a
     * 2-legged token the number goes in {@code device}; with a 3-legged one pass null. Anything
     * but a complete circle is an exception, never a location. {@code maxAgeSeconds} null = any age.
     */
    public DeviceLocation locationRetrieve(AccessToken token, String phoneNumber, Integer maxAgeSeconds)
            throws IOException, InterruptedException {
        HttpResponse<String> r = camaraPost(token, "/location-retrieval/v1/retrieve", null,
                locationExtra(phoneNumber, null, maxAgeSeconds));
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), json(r));
        }
        Map<String, String> top = json(r);
        Instant at = instantOf(top.get("lastLocationTime"));
        Circle area = circleOf(r.body(), "area");
        if (at == null || area == null || !r.body().contains("\"CIRCLE\"")) {
            throw new NvApiException(200, "invalid_response", "no complete circle location");
        }
        return new DeviceLocation(at, area);
    }

    /**
     * {@code POST /location-verification/v3/verify}: is the device inside {@code area}? The
     * result is exactly TRUE, FALSE or PARTIAL; a 422 (cannot locate, location too old) is an
     * {@link NvApiException}, never a verdict.
     */
    public LocationVerification locationVerify(AccessToken token, String phoneNumber, Circle area,
                                               Integer maxAgeSeconds) throws IOException, InterruptedException {
        Objects.requireNonNull(area, "area");
        String areaJson = "\"area\":{\"areaType\":\"CIRCLE\",\"center\":{\"latitude\":" + area.latitude()
                + ",\"longitude\":" + area.longitude() + "},\"radius\":" + area.radius() + "}";
        HttpResponse<String> r = camaraPost(token, "/location-verification/v3/verify", null,
                locationExtra(phoneNumber, areaJson, maxAgeSeconds));
        Map<String, String> answer = json(r);
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), answer);
        }
        String result = answer.get("verificationResult");
        Instant at = instantOf(answer.get("lastLocationTime"));
        if (!"TRUE".equals(result) && !"FALSE".equals(result) && !"PARTIAL".equals(result) || at == null) {
            throw new NvApiException(200, "invalid_response", "no verificationResult");
        }
        Integer rate = answer.get("matchRate") == null ? null : Integer.valueOf(answer.get("matchRate"));
        return new LocationVerification(result, rate, at);
    }

    /** {@code POST /kyc-age-verification/v0.3/verify}: is the contract holder at least {@code ageThreshold}? */
    public AgeCheck kycAgeVerify(AccessToken token, String phoneNumber, int ageThreshold, KycIdentity identity,
                                 boolean includeContentLock, boolean includeParentalControl)
            throws IOException, InterruptedException {
        KycIdentity who = identity == null ? KycIdentity.none() : identity;
        StringBuilder extra = new StringBuilder("\"ageThreshold\":").append(ageThreshold);
        appendText(extra, "idDocument", who.idDocument());
        appendText(extra, "name", who.name());
        appendText(extra, "givenName", who.givenName());
        appendText(extra, "familyName", who.familyName());
        appendText(extra, "middleNames", who.middleNames());
        appendText(extra, "familyNameAtBirth", who.familyNameAtBirth());
        appendText(extra, "birthdate", who.birthdate() == null ? null : who.birthdate().toString());
        appendText(extra, "email", who.email());
        if (includeContentLock) {
            extra.append(",\"includeContentLock\":true");
        }
        if (includeParentalControl) {
            extra.append(",\"includeParentalControl\":true");
        }
        HttpResponse<String> r = camaraPost(token, "/kyc-age-verification/v0.3/verify", phoneNumber, extra.toString());
        Map<String, String> answer = json(r);
        if (r.statusCode() != 200) {
            throw NvApiException.of(r.statusCode(), answer);
        }
        String check = answer.get("ageCheck");
        // The spec's ageCheck is a string: a JSON boolean is not an answer, whatever its text.
        if (!r.body().matches("(?s).*\"ageCheck\"\\s*:\\s*\".*")
                || !"true".equals(check) && !"false".equals(check) && !"not_available".equals(check)) {
            throw new NvApiException(200, "invalid_response", "no ageCheck");
        }
        return new AgeCheck(check, answer.get("verifiedStatus") == null ? null : "true".equals(answer.get("verifiedStatus")),
                answer.get("identityMatchScore") == null ? null : Integer.valueOf(answer.get("identityMatchScore")),
                answer.get("contentLock"), answer.get("parentalControl"));
    }

    private static String locationExtra(String phoneNumber, String areaJson, Integer maxAgeSeconds) {
        StringBuilder b = new StringBuilder();
        if (phoneNumber != null) {
            b.append("\"device\":{\"phoneNumber\":\"").append(FlatJson.escape(phoneNumber)).append("\"}");
        }
        if (areaJson != null) {
            b.append(b.length() > 0 ? "," : "").append(areaJson);
        }
        if (maxAgeSeconds != null) {
            b.append(b.length() > 0 ? "," : "").append("\"maxAge\":").append(maxAgeSeconds);
        }
        return b.length() == 0 ? null : b.toString();
    }

    private static void appendText(StringBuilder b, String name, String value) {
        if (value != null) {
            b.append(",\"").append(name).append("\":\"").append(FlatJson.escape(value)).append('"');
        }
    }

    private static Instant instantOf(String text) {
        try {
            return text == null ? null : Instant.parse(text);
        } catch (java.time.format.DateTimeParseException e) {
            return null;
        }
    }

    /** The circle member {@code name} of a response body, or null unless centre and radius are all numbers. */
    private static Circle circleOf(String body, String name) {
        int at = body.indexOf("\"" + name + "\"");
        if (at < 0) {
            return null;
        }
        String rest = body.substring(at);
        Double lat = number(rest, "latitude");
        Double lon = number(rest, "longitude");
        Double radius = number(rest, "radius");
        return lat == null || lon == null || radius == null ? null : new Circle(lat, lon, radius);
    }

    private static Double number(String text, String member) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + member + "\"\\s*:\\s*(-?[0-9]+(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)").matcher(text);
        return m.find() ? Double.valueOf(m.group(1)) : null;
    }

    // -------------------------------------------------------------- plumbing

    private HttpRequest.Builder authorized(HttpRequest.Builder b, AccessToken token, String method, String url) {
        b.header("x-correlator", UUID.randomUUID().toString());
        if (config.apiKey() != null && !config.apiKey().isBlank()) {
            b.header("X-Api-Key", config.apiKey());
        }
        if (token.dpopBound()) {
            if (config.dpopKey() == null) {
                throw new IllegalStateException("a DPoP-bound token needs the DPoP key that bound it");
            }
            return b.header("Authorization", "DPoP " + token.value())
                    .header("DPoP", config.dpopKey().dpopProof(method, url, token.value()));
        }
        return b.header("Authorization", "Bearer " + token.value());
    }

    private AccessToken token(Map<String, String> form) throws IOException, InterruptedException {
        return token(form, true);
    }

    private AccessToken token(Map<String, String> form, boolean withClientAuth) throws IOException, InterruptedException {
        if (withClientAuth) {
            clientAuth(form, config.tokenEndpoint());
        }
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(config.tokenEndpoint()))
                .header("Content-Type", "application/x-www-form-urlencoded");
        if (config.dpopKey() != null) {
            b.header("DPoP", config.dpopKey().dpopProof("POST", config.tokenEndpoint(), null));
        }
        HttpResponse<String> r = send(b.POST(HttpRequest.BodyPublishers.ofString(form(form))));
        Map<String, String> body = json(r);
        if (r.statusCode() != 200 || body.get("access_token") == null) {
            throw NvApiException.of(r.statusCode(), body);
        }
        String type = body.get("token_type");
        if (!"Bearer".equalsIgnoreCase(type) && !"DPoP".equalsIgnoreCase(type)) {
            throw new NvApiException(r.statusCode(), "invalid_response", "unknown token_type");
        }
        return new AccessToken(body.get("access_token"), "DPoP".equalsIgnoreCase(type),
                parseLong(body.get("expires_in"), 0), body.get("scope"), body.get("id_token"));
    }

    /** private_key_jwt when a client key is configured; otherwise a public client (lab only). */
    private void clientAuth(Map<String, String> form, String audience) {
        form.put("client_id", config.clientId());
        if (config.clientKey() != null) {
            form.put("client_assertion_type", CLIENT_ASSERTION_TYPE);
            form.put("client_assertion", config.clientKey().clientAssertion(config.clientId(), audience));
        }
    }

    private HttpResponse<String> send(HttpRequest.Builder b) throws IOException, InterruptedException {
        return http.send(b.timeout(config.timeout()).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Map<String, String> json(HttpResponse<String> r) {
        try {
            return FlatJson.parse(r.body());
        } catch (IllegalArgumentException notJson) {
            return Map.of();
        }
    }

    static String form(Map<String, String> fields) {
        StringBuilder b = new StringBuilder();
        for (Map.Entry<String, String> e : fields.entrySet()) {
            if (e.getValue() == null) {
                continue;
            }
            if (b.length() > 0) {
                b.append('&');
            }
            b.append(enc(e.getKey())).append('=').append(enc(e.getValue()));
        }
        return b.toString();
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static long parseLong(String s, long fallback) {
        try {
            return s == null ? fallback : Long.parseLong(s);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
