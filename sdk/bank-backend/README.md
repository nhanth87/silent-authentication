# CAMARA v2 bank backend SDK

`et.restlink:bank-backend-sdk` is the **customer backend** half of CAMARA Number
Verification v2 (request Phase 1.4) and SIM Swap v2. It covers everything the bank's server does
and nothing the device should. It uses `java.net.http` only, has zero third-party
runtime dependencies and targets Java 25. The device half lives in `../ue-android`,
`../ue-ios` and `../ue-web`. Design:
[`../../docs/design/camara-nv2-phase1-2.md`](../../docs/design/camara-nv2-phase1-2.md).

```java
Jose clientKey = Jose.fromPrivateJwk(vault.read("nv-client-key"));    // registered as private_key_jwt
NumberVerificationBackend nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
        "https://op.example/authorize", "https://op.example/token", "https://op.example/bc-authorize",
        "https://op.example/camara", "bank-a", "https://bank.example/cb",
        "dpv:FraudPreventionAndDetection", clientKey,
        Jose.generate(null),            // DPoP key, or null for Bearer tokens
        Duration.ofSeconds(5)));

// 1. login request from the app
var started = nv.start(userSessionId, null);           // PKCE S256, state, nonce, prompt=none
app.send(started.authorizeUrl());                       // the device SDK runs it over cellular

// 2. the app returns the code + state the device SDK caught
var done = nv.complete(code, state);                    // state used once; private_key_jwt [+ DPoP]
boolean verified = nv.verify(done.token(), claimedNumber);   // or verifyHashed(...)
```

| Call | Wire |
|---|---|
| `start(session, loginHint, scopes…)` | builds `/authorize?…&code_challenge=S256(verifier)&prompt=none`; the verifier, nonce and session stay in `PendingAuthorizations` |
| `complete(code, state)` | takes the state **once**, then `POST /token` with `authorization_code`, `code_verifier`, `private_key_jwt` assertion and a DPoP proof if configured |
| `clientCredentials(scope)` | `POST /token` `grant_type=client_credentials` with `private_key_jwt`: a 2-legged token that names no user, for SIM Swap with `phoneNumber` in the body |
| `ciba(loginHint, scope)` | `POST /bc-authorize` with `operatortoken:…`, `ipport:…` or `tel:+…`, then polls `/token` |
| `jwtBearer(subject, scope)` | `POST /token` `grant_type=jwt-bearer`, assertion `sub=operatortoken:…` |
| `verifyWithOperatorToken(operatorToken, phoneNumber)` | SIM-based in one call, for the device SDKs' `SilentLogin`: `jwtBearer("operatortoken:" + token, SCOPE_VERIFY)` then `verify`. Returns `TRUE` / `FALSE` (the verdict; a usable token for another number is `FALSE`), or **`null`** when the token grant was refused with a 4xx OAuth error such as `invalid_grant` (expired, spent, unknown token): tell the device "unusable" so it falls back to network-based. A 5xx, a refused `/verify` and a transport error are thrown, never `null` |
| `verify` / `verifyHashed` | `POST /number-verification/v2/verify` with `phoneNumber`, or `hashedPhoneNumber` = SHA-256 hex of the E.164 number |
| `devicePhoneNumber` | `GET /number-verification/v2/device-phone-number` |
| `withNumberVerification(NvApiVersion.V1)` | the same three calls on `/number-verification/v1` (NV 1.0.0, ICM r0.2.1) for an operator that exposes only that release; v2 stays the default |
| `simSwapCheck(token[, phoneNumber], maxAgeHours)` | `POST /sim-swap/v2/check {maxAge}` (1 to 2400 h) → `swapped`; `phoneNumber` only with a 2-legged token |
| `simSwapRetrieveDate(token, phoneNumber)` | `POST /sim-swap/v2/retrieve-date` → `SimSwapDate(latestSimChange, monitoredPeriod)` |
| `deviceSwapCheck(token[, phoneNumber], maxAgeHours)` | `POST /device-swap/v1/check {maxAge}` → `swapped`: the handset behind the number changed (IMEI; a new software version is not a change) |
| `deviceSwapRetrieveDate(token, phoneNumber)` | `POST /device-swap/v1/retrieve-date` → `DeviceSwapDate(latestDeviceChange, monitoredPeriod)` |
| `unconditionalForwardingActive(token, phoneNumber)` | `POST /call-forwarding-signal/v0.5/check-unconditional-forwarding` → `active` |
| `callForwardings(token, phoneNumber)` | `POST /call-forwarding-signal/v0.5/retrieve-forwardings` → `["unconditional", "conditional_busy", …]` or `["inactive"]` |
| `numberRecycled(token, phoneNumber, specifiedDate)` | `POST /number-recycling/v0.3/check` → `phoneNumberRecycled`: the number went to another contract holder after that day |
| `kycTenure(token, phoneNumber, tenureDate)` | `POST /kyc-tenure/v0.3/check-tenure` → `Tenure(tenureDateCheck, contractType)` |
| `riskSignals(phoneNumber, simSwapHours, deviceSwapHours)` | SIM Swap check, Device Swap check and unconditional forwarding, one `clientCredentials` token each → `RiskSignals(simSwapped, deviceSwapped, unconditionalForwarding)`; a check without an answer is `null` |

**Which token for which call.** Number Verification needs a token bound to the line: an
authorization code from the device (v1, network-based), or `ciba` / `jwtBearer` with
`operatortoken:<TS.43 temporary token>` (v2, SIM-based). SIM Swap asks about a number the bank
already knows, so the simplest form is 2-legged: `clientCredentials(SCOPE_SIM_SWAP_CHECK)`, then
`simSwapCheck(token, number, maxAgeHours)`. Step-by-step guides with the device side:
[Android](../ue-android/README.md#build-a-bank-login-app-step-by-step),
[iOS](../ue-ios/README.md#build-a-bank-login-app-step-by-step),
[Web](../ue-web/README.md#build-a-bank-login-app-step-by-step).

As an alternative 3-legged form, SIM Swap uses the same login: `start(session, null, SCOPE_SIM_SWAP_CHECK)` (or
`SCOPE_SIM_SWAP_RETRIEVE_DATE`), the device SDK runs the URL over cellular, then
`complete()` gives the token for the call. A token is good for one CAMARA call.

### Fraud signals: Device Swap, Call Forwarding, Number Recycling, KYC Tenure

These APIs ask about a number the bank already trusts, so they take 2-legged tokens
(`clientCredentials(scope)`) and the number in the body. A token serves one call. Register the
bank's client for the `client_credentials` grant and these scopes:

| Scope | Method |
|---|---|
| `sim-swap:check`, `sim-swap:retrieve-date` | `simSwapCheck`, `simSwapRetrieveDate` |
| `device-swap:check`, `device-swap:retrieve-date` | `deviceSwapCheck`, `deviceSwapRetrieveDate` |
| `call-forwarding-signal:unconditional-forwarding:check` | `unconditionalForwardingActive` |
| `call-forwarding-signal:forwardings:retrieve` | `callForwardings` |
| `number-recycling:check` | `numberRecycled` |
| `kyc-tenure:check-tenure` | `kycTenure` |
| `location-retrieval:read` | `locationRetrieve(token, phoneNumber, maxAgeSeconds)` → `DeviceLocation` (time + circle) |
| `location-verification:verify` | `locationVerify(token, phoneNumber, circle, maxAgeSeconds)` → `TRUE`, `FALSE` or `PARTIAL` (+ `matchRate`) |
| `kyc-age-verification:verify` | `kycAgeVerify(token, phoneNumber, ageThreshold, identity, includeContentLock, includeParentalControl)` → `AgeCheck` |

`AgeCheck.ofAge()` is true only for an explicit `"true"`; `"not_available"` is not "false" and is
not "of age" either, so a bank that needs an answer sends the customer to document upload. A 422
(`…UNABLE_TO_LOCATE`, location older than `maxAge`) or 404 is an `NvApiException`, never a
verdict.

At login, after Number Verification answered `true`:

```java
NumberVerificationBackend.RiskSignals r = nv.riskSignals(phone, 72, 48);
if (r.anyRaised()) {
    // SIM changed within 72 h, handset changed within 48 h, or every call is forwarded:
    // hold the login and ask for another factor; never send an SMS or voice code to a
    // number with unconditional forwarding on.
} else if (!r.allClear()) {
    // A check had no answer (null): not "all clear". Allow the login if your policy
    // accepts Number Verification alone, but step up before any payment.
} else {
    // All three answered false.
}
```

| Signal | `true` | `false` | `null` (no answer) |
|---|---|---|---|
| `simSwapped` | hold: a fresh SIM is how codes are stolen | clear | unknown: step up for payments |
| `deviceSwapped` | hold: same number, new handset (a lost or stolen phone too) | clear | unknown, e.g. the operator has watched the number for less than the window |
| `unconditionalForwarding` | hold; no voice or SMS code | clear | unknown |

At onboarding or account recovery, with dates the bank keeps:

```java
// Has the number changed hands since we last verified it?
boolean recycled = nv.numberRecycled(nv.clientCredentials(NumberVerificationBackend.SCOPE_NUMBER_RECYCLING_CHECK),
        phone, lastVerifiedDate);
// Has the line been active with the operator for at least six months?
NumberVerificationBackend.Tenure t = nv.kycTenure(
        nv.clientCredentials(NumberVerificationBackend.SCOPE_KYC_TENURE_CHECK), phone, LocalDate.now().minusMonths(6));
```

`recycled == true`: do not send anything to the number until the customer proves it again.
`t.tenureDateCheck() == false`: a new line, weigh it in the onboarding risk score.
A date the operator cannot evaluate (too old, or in the future) is `NvApiException` with code
`OUT_OF_RANGE`; a number without a record is `IDENTIFIER_NOT_FOUND`.

What the answers mean and where the operator gets them: [`docs/design/fraud-signal-apis.md`](../../docs/design/fraud-signal-apis.md).
The demo bank (`demo/server/DemoBank.java`) runs `riskSignals` after every phone login; the
Android emulator run shows it holding a login after a device swap and after call forwarding
(`CORE=full SIM_CHANGE=random-old scripts/android-demo-e2e.sh`, scenarios E and F).

Rules the SDK enforces:

- **No shared secret anywhere.** Client authentication is `private_key_jwt`: the
  assertion has `iss = sub = client_id`, `aud` set to the endpoint, a unique `jti`
  and a 60 s lifetime.
- **State is redeemed once.** A replayed, unknown or expired state (300 s) never
  reaches `/token`.
- **DPoP.** A DPoP-bound token always goes out with `Authorization: DPoP` and a
  fresh proof carrying `ath`. If the provider answers with a Bearer token, the SDK
  keeps it as Bearer (CAMARA: DPoP support is the provider's choice).
- **Strict verdict.** `verify`, `simSwapCheck`, `deviceSwapCheck`, `unconditionalForwardingActive`,
  `numberRecycled` and `kycTenure` read only an explicit boolean. Any other
  answer is false or an `NvApiException` carrying the CAMARA or OAuth code.
- **Nothing is logged.** `AccessToken.toString()` redacts the token.
- **Per-instance state.** `PendingAuthorizations` lives in memory, one per
  instance. A multi-instance bank needs a shared store with the same semantics
  (atomic take, TTL, bounded size), or sticky sessions.

## Reference login backend (used by the Android, iOS and Web guides)

The device guides ([Android](../ue-android/README.md#build-a-bank-login-app-step-by-step),
[iOS](../ue-ios/README.md#build-a-bank-login-app-step-by-step),
[Web](../ue-web/README.md#build-a-bank-login-app-step-by-step)) all talk to **one** bank backend with
six endpoints. The device SDKs try the SIM-based login (v2) first and fall back to the network-based
login (v1) by themselves; the backend serves both. The two classes are in the repository as
[`scripts/sdk-e2e/login-backend/`](../../scripts/sdk-e2e/login-backend/com/bank/login), and
`scripts/login-backend-e2e.sh` runs them end to end. This section is that backend, complete. Both classes below were compiled and run
end to end against the packaged Restlink servers: silent login, wrong number, no mobile data, QR
login with the right and the wrong binding code, the same login through the HTTP endpoints, and the
Android `SilentLogin` with a lab TS.43 token (v2) and with an unusable token falling back to v1
(16 checks, all passing).

### The contract the apps and pages use

| Endpoint | Request body | Answer |
|---|---|---|
| `POST /api/login/operator-token` | `{"phone":"+251911111111","operatorToken":"…"}` (v2) | as `complete`, or `{"tokenUnusable":true}` when the token could not be used: the device SDK then runs v1 |
| `POST /api/login/start` | `{"phone":"+251911111111"}` | `{"loginId":"…","authorizeUrl":"https://sas…/authorize?…","state":"…"}` (`state` is for a web callback page; apps ignore it) |
| `POST /api/login/complete` | `{"loginId":"…","code":"…","state":"…"}` | `{"loginSuccess":true,"session":"…"}` or `{"loginSuccess":false,"reason":"…","next":"OTP"}` |
| `POST /api/login/failed` | `{"loginId":"…","error":"access_denied"}` | `{"loginSuccess":false,"reason":"access_denied","next":"OTP"}` |
| `POST /api/login/qr/start` | `{"phone":"+251911111111"}` (desktop) | `{"qrId":"…","qrPayload":"silentauth://qr-session/…","bindingCode":"47","expiresInSeconds":120}` |
| `POST /api/login/qr/status` | `{"qrId":"…"}` (desktop polls) | `{"loginSuccess":false,"pending":true}` until the phone claims, then as `complete` |

`loginSuccess` is the **only** field a client acts on: `true` comes with the bank's own `session`,
anything else is `false`. `reason` is for logs and wording, `next` says what to offer instead.

### How the bank decides true or false

```
 v2: device SDK got a TS.43 token ──► POST /api/login/operator-token
     nv.verifyWithOperatorToken(token, phone)    JWT bearer sub=operatortoken:… then /verify
        null  ─► {"tokenUnusable":true}         the device falls back to v1
        false ─► {"loginSuccess":false,"reason":"NUMBER_NOT_VERIFIED","next":"OTP"}
        true  ─► SIM Swap, as below
 v1: device SDK caught the redirect ──► code + state ──► POST /api/login/complete
     nv.complete(code, state)                       state taken once (CSRF, replay), PKCE verifier sent
     nv.verify(token, phone)            ──► false ─► {"loginSuccess":false,"reason":"NUMBER_NOT_VERIFIED","next":"OTP"}
        │ true
     nv.clientCredentials(sim-swap:check)
     nv.simSwapCheck(t, phone, 240)     ──► true  ─► {"loginSuccess":false,"reason":"SIM_SWAPPED","next":"OTP"}
        │ false                         ──► error ─► {"loginSuccess":false,"reason":"SIM_SWAP_UNKNOWN","next":"OTP"}
     sessions.issue(phone)              ──────────► {"loginSuccess":true,"session":"…"}
```

| Number Verification `verify` | SIM Swap `check` (240 h) | `loginSuccess` | `reason` |
|---|---|---|---|
| `true` | `false` | **true** | — |
| `true` | `true` | false | `SIM_SWAPPED` (step-up: OTP) |
| `true` | no answer / error | false | `SIM_SWAP_UNKNOWN` (never assume "not swapped") |
| `false` | not asked | false | `NUMBER_NOT_VERIFIED` |
| error / timeout | not asked | false | the CAMARA code, or `SERVICE_UNAVAILABLE` |

The QR login of a computer ends the same way: when the phone has claimed and the gateway says
`devicePhoneNumberVerified: true`, the backend runs the same SIM Swap check and answers
`loginSuccess` true or false to the polling page.

### Step 1: configure the SDK

```java
NumberVerificationBackend nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
        "https://sas.example.et/authorize",        // the gateway's endpoints (discovery document)
        "https://sas.example.et/token",
        "https://sas.example.et/bc-authorize",
        "https://sas.example.et/camara",            // CAMARA API root
        "bank-a",                                   // client_id registered with the gateway
        "https://bank.example.et/cb",               // registered redirect_uri (the SDK catches it)
        "dpv:FraudPreventionAndDetection",          // purpose
        Jose.fromPrivateJwk(vault.read("nv-client-key")),   // private_key_jwt key, never a secret
        null,                                       // DPoP key, or null for Bearer tokens
        Duration.ofSeconds(5),
        System.getenv("SAS_TENANT_KEY")));          // X-Api-Key: production answers 401 without it
LoginService login = new LoginService(nv, phone -> bankSessions.issue(phone),
        "https://sas.example.et", System.getenv("SAS_TENANT_KEY"));
new LoginHttp(login).start(8080);                  // behind the bank's TLS front end
```

The tenant key (`X-Api-Key`) is required in production on `/verify`, `/sim-swap` and the QR
operations: the gateway bills per tenant and refuses unknown callers. The SDK sends it on every CAMARA
API call and never to the OAuth endpoints.

### Step 2: the login logic (`LoginService.java`)

```java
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
```

### Step 3: the HTTP endpoints (`LoginHttp.java`)

JDK `HttpServer` only, so it runs as it is. In a bank the same six routes go into the existing
service (Spring, Quarkus, Node), behind TLS and the bank's usual rate limits.

```java
package com.bank.login;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The HTTP face of {@link LoginService}. JDK HttpServer only, so it runs as is; in a real bank
 * the same six routes go into the existing Spring / Quarkus / Node service, behind TLS.
 */
public final class LoginHttp {

    private final LoginService login;
    private final ObjectMapper json = new ObjectMapper();

    public LoginHttp(LoginService login) {
        this.login = login;
    }

    /** On every interface; put it behind the bank's TLS front end. */
    public HttpServer start(int port) throws IOException {
        return start(new InetSocketAddress(port));
    }

    /** On one address, e.g. {@code new InetSocketAddress("127.0.0.1", 8080)} behind a local proxy. */
    public HttpServer start(InetSocketAddress address) throws IOException {
        HttpServer server = HttpServer.create(address, 0);
        server.createContext("/api/login/operator-token", ex -> handle(ex, body -> {
            LoginService.Outcome o = login.withOperatorToken(body.path("phone").asText(),
                    body.path("operatorToken").asText());
            return o == null ? Map.of("tokenUnusable", true) : o.toJson();
        }));
        server.createContext("/api/login/start", ex -> handle(ex, body -> {
            LoginService.Start s = login.start(body.path("phone").asText());
            return Map.of("loginId", s.loginId(), "authorizeUrl", s.authorizeUrl(), "state", s.state());
        }));
        server.createContext("/api/login/complete", ex -> handle(ex, body ->
                login.complete(body.path("loginId").asText(), body.path("code").asText(),
                        body.path("state").asText()).toJson()));
        server.createContext("/api/login/failed", ex -> handle(ex, body ->
                login.failed(body.path("loginId").asText(), body.path("error").asText(null)).toJson()));
        server.createContext("/api/login/qr/start", ex -> handle(ex, body -> {
            // What the bank itself sees of the computer: shown on the phone ("Chrome on Windows").
            LoginService.QrStart q = login.startQr(body.path("phone").asText(),
                    describe(ex.getRequestHeaders().getFirst("User-Agent")), null);
            return Map.of("qrId", q.qrId(), "qrPayload", q.qrPayload(),
                    "bindingCode", q.bindingCode() == null ? "" : q.bindingCode(),
                    "expiresInSeconds", q.expiresInSeconds());
        }));
        server.createContext("/api/login/qr/status", ex -> handle(ex, body ->
                login.qrStatus(body.path("qrId").asText()).toJson()));
        server.start();
        return server;
    }

    /** "Chrome on Windows" from a User-Agent; null when nothing is recognised (the phone omits it). */
    static String describe(String userAgent) {
        if (userAgent == null) return null;
        String browser = userAgent.contains("Edg/") ? "Edge" : userAgent.contains("Firefox/") ? "Firefox"
                : userAgent.contains("Chrome/") ? "Chrome" : userAgent.contains("Safari/") ? "Safari" : null;
        String os = userAgent.contains("Windows") ? "Windows" : userAgent.contains("Mac OS X") ? "macOS"
                : userAgent.contains("Linux") ? "Linux" : null;
        if (browser == null && os == null) return null;
        return browser == null ? os : os == null ? browser : browser + " on " + os;
    }

    private interface Route {
        Object answer(JsonNode body) throws Exception;
    }

    private void handle(HttpExchange ex, Route route) throws IOException {
        int status = 200;
        Object answer;
        try {
            if (!"POST".equals(ex.getRequestMethod())) {
                status = 405;
                answer = Map.of("error", "POST only");
            } else {
                answer = route.answer(json.readTree(ex.getRequestBody()));
            }
        } catch (Exception e) {
            status = 503;                       // never leak the cause to the client
            answer = Map.of("loginSuccess", false, "reason", "SERVICE_UNAVAILABLE", "next", "OTP");
        }
        byte[] bytes = json.writeValueAsString(answer).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
```

### Production checklist for the backend

- Keep `PendingAuthorizations` and the two pending maps in a shared store (atomic take, 5 min TTL)
  when the backend runs on more than one instance, or use sticky sessions.
- `sessions.issue(phone)` is the bank's own session (cookie or token). The phone number stays on the
  server; send the app only the session.
- Log `reason`, never the code, the state, the access token or the full phone number.
- Count failures per phone number and per device, and send repeated failures to OTP.

## Build / test

```bash
(cd sdk/bank-backend && mvn -o test)
./scripts/camara-nv2-conformance.sh      # this SDK + ue-sdk-android against the packaged dists
```

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, private builds, **a permissive (Apache-2.0/MIT) SDK option** for apps that cannot carry AGPL, L1/L2 SLA and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
