package com.bank.login;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import et.restlink.nvbackend.AccessToken;
import et.restlink.nvbackend.NumberVerificationBackend;
import et.restlink.nvbackend.NvApiException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The bank's login logic behind four HTTP endpoints (see the README for the JSON):
 *
 * <pre>
 * POST /api/login/operator-token {phone, operatorToken} -> Outcome, or {tokenUnusable:true} (device then runs v1)
 * POST /api/login/start      {phone}                  -> {loginId, authorizeUrl, state}
 * POST /api/login/complete   {loginId, code, state}   -> Outcome
 * POST /api/login/failed     {loginId, error}         -> Outcome (always FALLBACK)
 * POST /api/login/qr/start   {phone}                  -> {qrId, qrPayload, bindingCode, expiresInSeconds}
 * GET  /api/login/qr/{qrId}                           -> Outcome (PENDING until the phone has claimed)
 * </pre>
 *
 * One instance per JVM. The pending maps are in memory: several instances need a
 * shared store with the same semantics (take once, expire) or sticky sessions.
 */
public final class LoginService {

    /** What the bank decided. Only LOGIN_OK carries a bank session. */
    public enum Result { LOGIN_OK, STEP_UP, FALLBACK, PENDING }

    /**
     * The answer the app or page receives, serialised as JSON:
     * {@code {"loginSuccess":true,"session":"..."}} or
     * {@code {"loginSuccess":false,"reason":"...","next":"OTP"}} ({@code "pending":true} while a
     * QR login waits for the phone).
     */
    public record Outcome(Result result, String reason, String session) {
        static Outcome ok(String session) { return new Outcome(Result.LOGIN_OK, null, session); }
        static Outcome stepUp(String reason) { return new Outcome(Result.STEP_UP, reason, null); }
        static Outcome fallback(String reason) { return new Outcome(Result.FALLBACK, reason, null); }
        static Outcome pending() { return new Outcome(Result.PENDING, null, null); }

        /** The one boolean the client acts on: true only with a bank session. */
        public boolean loginSuccess() { return result == Result.LOGIN_OK; }

        public boolean isPending() { return result == Result.PENDING; }

        /** What the client offers when loginSuccess is false: a one-time code, always available. */
        public String next() { return loginSuccess() || isPending() ? null : "OTP"; }

        /** The JSON body of the HTTP answer. */
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("loginSuccess", loginSuccess());
            if (isPending()) m.put("pending", true);
            if (session != null) m.put("session", session);
            if (reason != null) m.put("reason", reason);
            if (next() != null) m.put("next", next());
            return m;
        }
    }

    /** {@code state} is for a web page, which checks it on its callback; apps leave it to the SDK. */
    public record Start(String loginId, String authorizeUrl, String state) {}

    public record QrStart(String qrId, String qrPayload, String bindingCode, long expiresInSeconds) {}

    /** The bank's own session issuer (JWT, opaque cookie, ...). Not part of the SDK. */
    public interface BankSessions {
        String issue(String phoneE164);
    }

    /** A SIM change within this many hours sends the login to step-up (OTP). */
    static final int SIM_SWAP_MAX_AGE_HOURS = 240;
    private static final Duration PENDING_TTL = Duration.ofMinutes(5);

    private record Pending(String phone, Instant created) {}

    private final NumberVerificationBackend nv;
    private final BankSessions sessions;
    private final String sasBaseUrl;        // e.g. https://sas.example.et
    private final String tenantApiKey;      // X-Api-Key of the bank's tenant
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, Pending> logins = new ConcurrentHashMap<>();
    private final Map<String, Pending> qrLogins = new ConcurrentHashMap<>();

    public LoginService(NumberVerificationBackend nv, BankSessions sessions,
                        String sasBaseUrl, String tenantApiKey) {
        this.nv = nv;
        this.sessions = sessions;
        this.sasBaseUrl = sasBaseUrl;
        this.tenantApiKey = tenantApiKey;
    }

    // ------------------------------------------------------------ SIM-based login (v2, tried first)

    /**
     * v2: the device SDK obtained a GSMA TS.43 temporary token (on iOS from the operator's App Clip) and
     * hands it to the bank, which presents it to the gateway (JWT bearer, sub=operatortoken:...).
     *
     * @return the outcome, or null when the token could not be used (expired, already used, refused):
     *         the device SDK then falls back to the network-based login (v1) by itself
     */
    public Outcome withOperatorToken(String phoneE164, String operatorToken) {
        try {
            Boolean verified = nv.verifyWithOperatorToken(operatorToken, phoneE164);
            if (verified == null) {
                return null;                                             // unusable: v1 next
            }
            if (!verified) {
                return Outcome.fallback("NUMBER_NOT_VERIFIED");          // a verdict, not a reason to try v1
            }
            return afterVerification(phoneE164);
        } catch (IOException e) {
            return Outcome.fallback("SERVICE_UNAVAILABLE");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Outcome.fallback("SERVICE_UNAVAILABLE");
        }
    }

    // ------------------------------------------------------------ network-based login (v1, the fallback)

    /** Step 1: the app asks to log in; the device SDK runs the URL over mobile data. */
    public Start start(String phoneE164) {
        String loginId = UUID.randomUUID().toString();
        logins.put(loginId, new Pending(phoneE164, Instant.now()));
        NumberVerificationBackend.Started started = nv.start(loginId, null);   // PKCE, state, nonce
        return new Start(loginId, started.authorizeUrl(), started.state());
    }

    /**
     * Step 3: the app sends the code and state the device SDK caught on the redirect.
     * Number Verification first, then SIM Swap; only both together log the user in.
     */
    public Outcome complete(String loginId, String code, String state) {
        Pending p = take(logins, loginId);
        if (p == null) {
            return Outcome.fallback("UNKNOWN_LOGIN");
        }
        try {
            NumberVerificationBackend.Completed done = nv.complete(code, state);  // state used once
            if (!loginId.equals(done.userSession())) {
                return Outcome.fallback("STATE_MISMATCH");
            }
            boolean verified = nv.verify(done.token(), p.phone());       // true only for a JSON true
            if (!verified) {
                return Outcome.fallback("NUMBER_NOT_VERIFIED");
            }
            return afterVerification(p.phone());
        } catch (NvApiException e) {
            return Outcome.fallback(e.code());                           // CAMARA / OAuth error code
        } catch (IOException e) {
            return Outcome.fallback("SERVICE_UNAVAILABLE");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Outcome.fallback("SERVICE_UNAVAILABLE");
        }
    }

    /** The device SDK could not run the login (no mobile data, access_denied, ...). */
    public Outcome failed(String loginId, String deviceError) {
        take(logins, loginId);                                           // the login id is spent
        return Outcome.fallback(deviceError == null ? "DEVICE_ERROR" : deviceError);
    }

    /** SIM Swap for a number the bank has just verified: 2-legged token, number in the body. */
    private Outcome afterVerification(String phoneE164) throws IOException, InterruptedException {
        try {
            AccessToken t = nv.clientCredentials(NumberVerificationBackend.SCOPE_SIM_SWAP_CHECK);
            boolean swapped = nv.simSwapCheck(t, phoneE164, SIM_SWAP_MAX_AGE_HOURS);
            if (swapped) {
                return Outcome.stepUp("SIM_SWAPPED");
            }
        } catch (NvApiException e) {
            return Outcome.stepUp("SIM_SWAP_UNKNOWN");                   // no evidence: never assume "not swapped"
        }
        return Outcome.ok(sessions.issue(phoneE164));
    }

    // ------------------------------------------------------------ QR login (desktop browser)

    /**
     * The desktop page asks for a QR login. The bank gets a single-use Number Verification
     * token for the stated number (CIBA, tel: hint) and opens the hand-off with it.
     *
     * @param device   what the bank sees of the desktop, e.g. "Chrome on Windows" (1..64 chars)
     * @param location coarse location, e.g. "Addis Ababa" (1..64 chars), or null
     */
    public QrStart startQr(String phoneE164, String device, String location)
            throws IOException, InterruptedException {
        AccessToken token = nv.ciba("tel:" + phoneE164, NumberVerificationBackend.SCOPE_VERIFY);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("phoneNumber", phoneE164);
        Map<String, String> initiator = new LinkedHashMap<>();
        if (device != null) initiator.put("device", device);
        if (location != null) initiator.put("location", location);
        if (!initiator.isEmpty()) body.put("initiator", initiator);

        HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(sasBaseUrl + "/qr-session/v1"))
                        .timeout(Duration.ofSeconds(5))
                        .header("Authorization", "Bearer " + token.value())
                        .header("X-Api-Key", tenantApiKey)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        if (r.statusCode() != 200) {
            throw new IOException("QR session refused: HTTP " + r.statusCode());
        }
        JsonNode a = json.readTree(r.body());
        String qrId = a.path("sessionId").asText(null);
        qrLogins.put(qrId, new Pending(phoneE164, Instant.now()));
        return new QrStart(qrId, a.path("qrPayload").asText(null),
                a.path("bindingCode").isTextual() ? a.path("bindingCode").asText() : null,
                a.path("expiresInSeconds").asLong(120));
    }

    /** The desktop page polls this until it is no longer PENDING. */
    public Outcome qrStatus(String qrId) {
        Pending p = qrLogins.get(qrId);
        if (p == null) {
            return Outcome.fallback("UNKNOWN_LOGIN");
        }
        try {
            HttpResponse<String> r = http.send(HttpRequest.newBuilder(
                                    URI.create(sasBaseUrl + "/qr-session/v1/" + qrId))
                            .timeout(Duration.ofSeconds(5))
                            .header("X-Api-Key", tenantApiKey)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() == 404) {
                qrLogins.remove(qrId);
                return Outcome.fallback("QR_EXPIRED");
            }
            if (r.statusCode() != 200) {
                return Outcome.pending();                                // transient: keep polling until expiry
            }
            JsonNode s = json.readTree(r.body());
            String state = s.path("state").asText("");
            if ("PENDING".equals(state)) {
                return Outcome.pending();
            }
            qrLogins.remove(qrId);
            JsonNode verified = s.path("devicePhoneNumberVerified");
            if ("RESOLVED".equals(state) && verified.isBoolean() && verified.booleanValue()) {
                return afterVerification(p.phone());                     // SIM Swap as for the phone login
            }
            String reason = s.path("fallbackReason").asText(null);
            return Outcome.fallback(reason == null ? "QR_" + state : reason);
        } catch (IOException e) {
            return Outcome.pending();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Outcome.pending();
        }
    }

    private static Pending take(Map<String, Pending> map, String id) {
        Pending p = id == null ? null : map.remove(id);
        return p == null || p.created().plus(PENDING_TTL).isBefore(Instant.now()) ? null : p;
    }
}
