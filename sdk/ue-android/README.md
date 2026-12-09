# Silent Auth UE SDK (Android)

**CAMARA Number Verification v2** on Android: the silent authorization request over a
requested cellular network, the TS.43 operator-token path for Wi-Fi, the
desktop → phone QR claim, and the older session-tuple poster below.

`et.restlink:ue-sdk-android` — device-side poster for the Silent Auth SAS
`POST /session-tuple` endpoint. Plain `java.net.HttpURLConnection`, zero
third-party runtime dependencies, Java 8 bytecode (Android minSdk 24).
Devices cannot observe the real CGNAT IP/port, so snapshots carry `ts` plus
an optional app-supplied MSISDN; nulls are omitted. No authentication logic.

## Usage guide: Number Verification and SIM Swap, network-based (v1) and SIM-based (v2)

Two parties take part in every flow. This SDK runs on the phone. The bank's server runs
[`../bank-backend`](../bank-backend/README.md) and makes every CAMARA call. The verdict is the
answer the **backend** gets from the operator. The app never sees a phone number, an IMSI, a token
or a verdict it could be fooled into trusting.

| | Number Verification v2 (`/verify`, `/device-phone-number`) | SIM Swap v2 (`/check`, `/retrieve-date`) |
|---|---|---|
| **v1 network-based**: the operator recognises the line from the mobile-data connection | device: `NumberVerification.authorize()` over cellular; backend: `start` → `complete` → `verify` | backend only: `clientCredentials` → `simSwapCheck(token, number, maxAge)` |
| **v2 SIM-based**: the SIM proves the line (GSMA TS.43), works on Wi-Fi | device: Digital Credentials API (OS sheet), or a TS.43 token from the operator; backend: `ciba` / `jwtBearer` with `operatortoken:` (or the Aggregator) → `verify` | same as v1: SIM Swap needs no device step |

### Step 0: configure once

```java
// backend (Java 25): sdk/bank-backend
NumberVerificationBackend nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
        "https://sas.example.et/authorize", "https://sas.example.et/token",
        "https://sas.example.et/bc-authorize", "https://sas.example.et/camara",
        "bank-a", "https://bank.example.et/cb",            // client_id and registered redirect_uri
        "dpv:FraudPreventionAndDetection", Jose.fromPrivateJwk(vault.read("nv-client-key")),
        null,                                               // DPoP key, or null for Bearer
        Duration.ofSeconds(5)));
```

```kotlin
// app: permissions ACCESS_NETWORK_STATE, CHANGE_NETWORK_STATE (+ READ_PHONE_STATE for LTE/NR)
val nv = NumberVerification.builder(applicationContext)
    .requirement(CellularRequirement.CELLULAR)              // or CELLULAR_4G_PLUS
    .expectedIssuer("https://sas.example.et")               // the gateway's discovery "issuer"
    .build()
```

### v1: Number Verification (network-based, silent)

```kotlin
// 1. backend: val started = nv.start(userSessionId, null)    → started.authorizeUrl() to the app
// 2. app: in a ViewModel or an application scope, never tied to the Activity
viewModelScope.launch(Dispatchers.IO) {
    val outcome = try {
        val r = nv.authorize(authorizeUrlFromBackend)          // cellular, even when Wi-Fi is up
        backend.sendCode(r.code(), r.state())                  // at once; never log or store it
    } catch (e: IOException) {                                 // every failure means "fall back"
        Fallback.from(e)                                       // see "When it fails" below
    }
    uiState.value = outcome
}
// 3. backend: var done = nv.complete(code, state);            // state is taken once
//             boolean ok = nv.verify(done.token(), claimedE164);   // or verifyHashed(...)
//             // or: String number = nv.devicePhoneNumber(done.token()) with SCOPE_DEVICE_PHONE_NUMBER
```

Run `authorize()` **off the main thread and outside the Activity's lifecycle**. When mobile data
comes up, the configuration changes (`mcc`/`mnc`) and Android can recreate the Activity in the
middle of the login. An Activity-bound call then runs twice or loses its result.

### v1: SIM Swap

SIM Swap is a question the backend asks about a number it already knows, usually the number it
just verified, so the phone does nothing:

```java
AccessToken t = nv.clientCredentials(NumberVerificationBackend.SCOPE_SIM_SWAP_CHECK);  // 2-legged
boolean swapped = nv.simSwapCheck(t, verifiedE164, 240);    // changed within the last 240 h?
// or: SimSwapDate d = nv.simSwapRetrieveDate(
//         nv.clientCredentials(NumberVerificationBackend.SCOPE_SIM_SWAP_RETRIEVE_DATE), verifiedE164);
//     d.latestSimChange() may be null: no change known within d.monitoredPeriod() days
```

A token is good for **one** CAMARA call, so take a new one per call. To bind SIM Swap to the
line itself instead (3-legged), run the v1 device step with
`nv.start(session, null, NumberVerificationBackend.SCOPE_SIM_SWAP_CHECK)` and call
`simSwapCheck(token, maxAge)` without a number.

### v2: Number Verification (SIM-based, for Wi-Fi)

A bank app cannot run EAP-AKA against the SIM. The token comes from one of two places:

1. **Android Digital Credentials API** (the standard path). Your backend asks an Aggregator for a
   request, and Android shows a consent sheet in which the user picks the SIM. The app gets an
   SD-JWT it cannot read and sends it to the backend. The backend gives it to the Aggregator, and
   the Aggregator presents the operator token to the operator. The app glue is in
   [SIM-based on Android](#sim-based-on-android-digital-credentials-api) below. This path is
   **not silent**. It needs a Play-certified phone and an Aggregator the operator has registered
   with Google.
2. **A GSMA TS.43 temporary token from the operator.** An operator app or OS component with carrier
   privileges gets it from the operator's entitlement server (`/ts43`, `AcquireTemporaryToken`).
   It reaches your backend, never a URL:

```java
// backend, with the bare TS.43 temporary token (single use)
AccessToken t = nv.jwtBearer("operatortoken:" + temporaryToken, NumberVerificationBackend.SCOPE_VERIFY);
// or CIBA: nv.ciba("operatortoken:" + temporaryToken, NumberVerificationBackend.SCOPE_VERIFY)
boolean ok = nv.verify(t, claimedE164);
```

`Builder.operatorTokens(…)` (the SDK putting `login_hint=operatortoken:` into the URL) is
**deprecated**, and the production gateway refuses it: the SDK reports
`AuthorizationException.OPERATOR_TOKEN_NOT_ACCEPTED`. Present the token from the backend instead.

### v2: SIM Swap

There is nothing SIM-based to add. After a v2 verification, the backend runs the
[v1 SIM Swap](#v1-sim-swap) call with the verified number. The temporary token is single use and
has already been spent on `/verify`.

### When it fails (all failures are `IOException`)

| What you get | Meaning | Next step |
|---|---|---|
| `CellularUnavailableException` | no usable mobile data (off, no SIM, Wi-Fi only, radio too old) | v2 if available, else OTP / passkey |
| `AuthorizationException` `access_denied` / `login_required` | the operator did not recognise the line (Wi-Fi route, VPN, other SIM) | v2 or OTP. Do not retry the same way |
| `AuthorizationException` `invalid_state` / `invalid_issuer` / `invalid_response` | the redirect is not this request's answer | OTP; report it, it may be an attack |
| `OPERATOR_TOKEN_NOT_ACCEPTED` | the deprecated device-token path is closed | present the token from the backend |
| timeout / transport error | network trouble within the 15 s budget | OTP |
| backend `verify` = `false` | the line is not the claimed number | OTP. Not proof of fraud on its own |
| backend `simSwapCheck` = `true` | the SIM changed recently | step-up or refuse high-value actions |

### Desktop login by QR (phone confirms)

The desktop shows a QR code and a two-digit binding code. The phone first reads where the sign-in
started (`QrSessionClient.initiation`) and asks the user "was this you?". It then claims with the
code the user typed. See [Desktop → phone QR hand-off](#desktop--phone-qr-hand-off-camara-nv-v2)
below. In production the binding code is mandatory.

## CAMARA Number Verification v2 (reference)

The device half of NV v2: carry the bank backend's OIDC authorization request
(`prompt=none`, PKCE S256) over the **cellular** network and hand the code back.
The backend redeems it (`private_key_jwt` + the PKCE verifier only it holds) and
calls `POST /number-verification/v2/verify`. That answer is the verdict, never
anything on the device. Design, state machine and test evidence:
[`../../docs/design/camara-nv2-device-sdk.md`](../../docs/design/camara-nv2-device-sdk.md).

```java
// Worker thread: blocking network I/O.
NumberVerification nv = NumberVerification.builder(context)
        .requirement(CellularRequirement.CELLULAR)    // or CELLULAR_4G_PLUS
        .expectedIssuer("https://sas.example.et")     // optional: RFC 9207 iss check
        .build();
try {
    AuthorizationResult r = nv.authorize(authorizeUrlFromBackend);
    backend.sendCode(r.code(), r.state());            // send at once; never log or store it
} catch (CellularUnavailableException | AuthorizationException e) {
    // fallback: OTP / passkey. Never retry over Wi-Fi without a token.
}
```

What happens inside:

1. **Validate** the URL: https, `response_type=code`, PKCE `S256`, `prompt=none`,
   `state`, `scope`, `client_id`, absolute `redirect_uri`, no repeated parameter.
   A broken request throws `IllegalArgumentException` and nothing is sent.
2. **Bring cellular up** with `ConnectivityManager.requestNetwork(TRANSPORT_CELLULAR +
   NET_CAPABILITY_INTERNET)`. This works **while Wi-Fi is the default route**, unlike
   `getActiveNetworkForType(TYPE_MOBILE)`, which only reports a network that is already
   up. Wait 5 s. Every hop is opened with `Network.openConnection(URL)`, and the request
   is unregistered when the call ends. `bindProcessToNetwork` is never used.
3. **Follow redirects** on that same network (max 10) until the `redirect_uri`. The
   redirect is caught, never loaded. `state` is compared in constant time.
4. **No cellular** (or the network answered `access_denied`): if an
   `OperatorTokenSource` is set, append `login_hint=operatortoken:<token>` and send
   over the default route (SIM-based, GSMA TS.43). Otherwise throw
   `CellularUnavailableException`.

The TS.43 token itself needs carrier privileges on the SIM
(`TelephonyManager.getIccAuthentication`), which a bank app does not have. It comes
from what the operator provides, and the SDK does not mint it.
The token Android's Digital Credentials API returns is **not** this token: see
[SIM-based on Android](#sim-based-on-android-digital-credentials-api) below.

Permissions: `ACCESS_NETWORK_STATE`, `CHANGE_NETWORK_STATE` (both normal), and
`READ_PHONE_STATE` only if you want the radio generation (LTE/NR). Without it the
bearer reports a conservative `GS_2G3G`. Timeouts: 5 s connect / 5 s read per hop,
one retry on a transport error, 15 s total. OAuth errors are never retried.
Privacy: the SDK logs nothing, exception messages never contain the URL, the code,
a token or a number, and `AuthorizationResult.toString()` redacts the code.

Every failure of `authorize()` is an `IOException` (`CellularUnavailableException`,
`AuthorizationException`, a timeout, a transport error), and every one means
"fall back". Only a request the backend built wrong is an `IllegalArgumentException`.
A thread interrupt cancels the call.

On a dual-SIM phone, request the chosen subscription's network yourself and pass it
in: `.bearerSource((need, t) -> CellularBearer.fromNetwork(network, tech))`.

### Hardening of the authorization path (2026-12-10)

- **No downgrade.** `allowInsecureHttpForLab(true)` admits an `http` first URL and
  `http` → `http` hops only. Once a chain is on https, a hop to `http` is refused
  (`invalid_response`) and not loaded, even in the lab.
- **Request shape.** Userinfo and a fragment in the authorization URL or in
  `redirect_uri` are refused (`IllegalArgumentException`) before anything is sent; a
  redirect hop with userinfo is refused as `invalid_response`.
- **Callback matching.** The redirect is the callback when scheme and host (letter
  case ignored), effective port and path match `redirect_uri`: `https://bank/cb` and
  `https://bank:443/cb` are the same callback; another path, host or port is not.
- **Issuer.** `expectedIssuer(String)`: the callback, success and error, must carry
  `iss` equal to it (RFC 9207 §2.4, simple string comparison); missing or different is
  `AuthorizationException.INVALID_ISSUER` and the code is never returned. Pass the
  `issuer` of the gateway's discovery document. Not set: `iss` is ignored.
- **State on errors.** An error redirect without this request's `state` is
  `invalid_state`, not the server's error.
- **Clock.** Budgets run on `System.nanoTime()`; a wall-clock step (the network setting
  the time) neither ends nor stretches a call.
- **Token source and the budget.** `OperatorTokenSource.fetch()` runs on the calling
  thread and the SDK starts no thread, so it cannot be interrupted; when it returns
  after the budget, the call ends with a `SocketTimeoutException` and nothing is sent.
- **Operator token (deprecated).** `Builder.operatorTokens(…)` and
  `AuthorizeUrl.withOperatorToken(…)` are deprecated: the device-carried token puts a
  credential into a URL. Present it from the bank backend instead (CIBA `login_hint` or
  the JWT bearer grant, `sdk/bank-backend`). Behaviour is unchanged, except that a
  gateway answering that path with `invalid_request` is reported as
  `AuthorizationException.OPERATOR_TOKEN_NOT_ACCEPTED`: the path is closed, fall back.
- **One Location.** An answer with two different `Location` headers is refused
  (`invalid_response`).
- **Host allow-list.** `allowedRedirectHosts("sas.example.et", "auth.operator.et")`
  (no default): every redirect hop must go to a listed host (exact, letter case
  ignored), or the answer is refused and the hop not loaded. The callback is never
  loaded and need not be listed. Not set: any host, as before.
- **Cookies.** The SDK keeps none of its own; `HttpURLConnection` uses the app's
  process-wide `CookieHandler` if the app installed one (unchanged).

## SIM-based on Android (Digital Credentials API)

The standard Android path of CAMARA Number Verification r4.2 for a phone that is on
Wi-Fi: the OS, not the app, runs TS.43 against the operator's entitlement server and
returns an operator token the app cannot read. Sources (in `docs/research/literature`):
the CAMARA r4.2 companion guide *Operator Token Acquisition*, and Android Developers,
*Implement phone number verification*. Audit and open points:
[`../../docs/design/android-sdk-audit-2026-12.md`](../../docs/design/android-sdk-audit-2026-12.md).

```
 app      CarrierIds.active(context)                     carrier ids, no permission
 app  ──► backend ──► Aggregator  POST /openid4vp/credentials {scope, nonce, carrier_ids}
      ◄── credential object           or  {error, fallback_options}  ─► OTP, nothing shown
 app      DigitalCredentialRequest.fromAggregator(answer, nonce).requestJson()
 app  ──► CredentialManager.getCredential()              OS consent sheet, user picks the SIM
 app      DigitalCredentialResponse.sdJwt(credentialJson, aggregatorId)
 app  ──► backend ──► Aggregator /token   assertion with sub = "vp_token:<SD-JWT>"
          backend ──► POST /number-verification/v2/verify
```

What this jar gives you is the three pure-Java steps: the carrier ids, the request JSON
(checked: `format`, `id`, `vct_values`, `credential_authorization_jwt`; a fallback
answer is a typed result, never a request), and the strict extraction of
`data.vp_token[<aggregator-id>][0]`. The call to the OS needs `androidx.credentials`
and an `Activity`, so it is app code:

```kotlin
// build.gradle: androidx.credentials:credentials + credentials-play-services-auth
suspend fun simBasedToken(activity: Activity, backend: Backend): String? {
    val ids = CarrierIds.active(activity)                       // empty list: no SIM to offer
    val nonce = backend.newNonce()
    val request = try {
        DigitalCredentialRequest.fromAggregator(backend.credentialRequest(ids, nonce), nonce)
    } catch (e: DigitalCredentialException) { return null }     // unusable answer: OTP
    if (!request.eligible()) return null                        // carrier_not_supported: OTP
    return try {
        val option = GetDigitalCredentialOption(requestJson = request.requestJson())
        val result = CredentialManager.create(activity)
            .getCredential(activity, GetCredentialRequest(listOf(option)))
        val credential = result.credential as? DigitalCredential ?: return null
        DigitalCredentialResponse.sdJwt(credential.credentialJson, request.aggregatorId())
    } catch (e: GetCredentialCancellationException) { null }    // user said no: do not retry
    catch (e: GetCredentialException) { null }                  // OS / Play services error
    catch (e: DigitalCredentialException) { null }              // answer not usable: OTP
}
// then at once: backend.exchange(sdJwt)  - never log it, never store it
```

- **It is not silent.** Android shows a system consent sheet that the app cannot
  suppress or restyle; the user chooses the SIM or declines. Call it on a user action,
  from the foreground. The SIM the user picks may differ from the carrier ids sent
  before: routing follows the token, not the pre-check.
- **The SD-JWT goes to the backend, not into `OperatorTokenSource`.** That interface
  feeds `login_hint=operatortoken:<token>` on `/authorize`, which takes a bare TS.43
  token. The SD-JWT wraps the token encrypted to the Aggregator; only the Aggregator
  can open it, in exchange for the signed assertion the backend sends to `/token`.
  The Restlink gateway accepts `operatortoken:` and has no `vp_token:` grant today.
- **Prerequisites that are not code.** A Play-certified device with current Google Play
  services (Android 10 or later); an Aggregator whose certificate the operator has
  asked Google to whitelist, operator by operator; an operator entitlement server that
  Android Telephony can reach and that issues the temporary token. Without all three
  the OS returns nothing and the app takes OTP.
- `CarrierIds.active` reads operator ids only: no IMSI, no number, no runtime permission.

## Usage (session tuple, pre-v2)

```java
// OFF the main thread — this is blocking network I/O
// (NetworkOnMainThreadException otherwise). Use a worker/executor.
SessionTupleClient client = new SessionTupleClient(3000, 3000); // connect/read, ms

TupleSnapshot snapshot = TupleSnapshot.now("+251911111111"); // msisdn optional, app-supplied
int status = client.post(
        "https://sas.example.et",    // SAS base URL — https required (see below)
        snapshot,
        tenantApiKey);               // nullable X-Api-Key

if (status != 200) {
    // non-fatal for login: SAS falls back to OTP/TOTP path
}
```

Request produced:

```
POST /session-tuple
Content-Type: application/json
X-Api-Key: <key>
X-Sas-Access-Tech: LTE

{"ts":1724200000000,"msisdn":"+251911111111","accessTech":"LTE"}
```

`TupleSnapshot.now(...)` declares `UNKNOWN` (and omits the field); take a
`CellularBearer` and use `TupleSnapshot.cellularNow(...)` below to send a real
bearer with the tuple.

## Logging in over the mobile network (2G/3G/4G/5G)

CAMARA Number Verification by IP-match only works if the request that the SAS
sees left through a **cellular data bearer**: only the PGW/GGSN can attest
`IP → MSISDN`. On Wi-Fi the address belongs to a ISP/enterprise NAT and the SAS
must fall back — so this SDK pins its own call to the cellular `Network`,
declares the radio in the tuple, and **fails closed** when there is no cellular
data at all.

```kotlin
// 1) Ask the SDK for a cellular bearer. Throws CellularUnavailableException if
//    mobile data is off / no validated cellular network exists — that IS the
//    answer, take the OTP path instead of retrying over Wi-Fi.
val bearer = try {
    CellularBearer.bind(context, CellularRequirement.CELLULAR_4G_PLUS)
} catch (e: CellularUnavailableException) {
    return loginWithOtp(reason = e.message)   // never "just try Wi-Fi"
}

// 2) Collect + post the tuple ON that bearer, off the main thread.
executor.execute {
    val snapshot = TupleSnapshot.cellularNow(claimedMsisdn, bearer.accessTech())
    SessionTupleClient().post(sasBaseUrl, snapshot, apiKey, bearer)
    bearer.close()
}
```

`CellularBearer` opens each request with `Network.openConnection(URL)`, so
**only the SDK's call** is pinned. Deliberately *not* used:
`ConnectivityManager.bindProcessToNetwork()` — it is process-wide (it would drag
push, analytics and every other SDK onto mobile data), needs
`CHANGE_NETWORK_STATE`, and is easy to leak when the callback is never
unregistered.

### Pinning a specific SIM (dual-SIM) or an explicit request

`ConnectivityManager.NetworkCallback` is an abstract class, which a plain-Java
artifact compiled without `android.jar` cannot subclass. If you need
`requestNetwork()` (a chosen subscription, or a guaranteed bearer even while
Wi-Fi is the default route), do it in your app and hand the `Network` to us:

```kotlin
private val cm = context.getSystemService(ConnectivityManager::class.java)
private val callback = object : ConnectivityManager.NetworkCallback() {
    override fun onAvailable(network: Network) {
        // API 21+; runs on a binder thread.
        val bearer = CellularBearer.fromNetwork(network, AccessTech.LTE)
        // post the tuple / fire the /verify-triggering request with `bearer`
        bearer.close()
        cm.unregisterNetworkCallback(this)   // always release the request
    }
    override fun onLost(network: Network) { /* drop the bearer, fall back */ }
    override fun onUnavailable() { loginWithOtp("no cellular data") }
}

cm.requestNetwork(
    NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        // dual-SIM, API 33+: .setNetworkSpecifier(
        //     telephonyManager.createForSubscriptionId(subId).cellularIdentifier)
        .build(),
    callback)      // or the (callback, timeoutMs) overload — do not wait forever
```

### Permissions and radio facts

| Need | API | Permission | Notes |
|------|-----|-----------|-------|
| Choose / pin the cellular `Network` | 21+ | `ACCESS_NETWORK_STATE` | what `CellularBearer` uses |
| `bindProcessToNetwork()` | 23+ | `CHANGE_NETWORK_STATE` | process-wide, **avoid** |
| `TelephonyManager.getDataNetworkType()` | 29+ | `READ_PHONE_STATE` | gives `NETWORK_TYPE_*`; falls back to `getNetworkType()` |
| `createForSubscriptionId()` | 25+ | `READ_PHONE_STATE` | dual-SIM bearer choice |

`NETWORK_TYPE_IWLAN` (Wi-Fi calling) is mapped to **`WIFI`**, not cellular: the
packets leave over the Wi-Fi network, so the operator cannot bind their IP to
your MSISDN. If the radio cannot be read the SDK declares `GS_2G3G`
(conservative — MAP PSI still answers for LTE/NR subscribers) and never guesses
`LTE`/`NR`.

### Without a radio API: plain JVM (formerly `et.restlink:ue-sdk`)

The jar needs no Android class to load, so a device that runs a plain JVM (an
IoT gateway or a laptop with a cellular modem) uses the same SDK.
`SessionTupleCollector` reads the network interfaces instead of the radio and
classifies them with `AccessTech.fromInterfaceName` (`rmnet*`, `ccmapi*`,
`pdp_ip*` and `wwan*` are cellular, declared `GS_2G3G`; `wlan*` and `en*` are
`WIFI`; tunnels and loopback are `UNKNOWN`):

```java
TupleSnapshot t = new SessionTupleCollector().collectCellular(CellularRequirement.CELLULAR);
// a cellular interface address wins over Wi-Fi; Wi-Fi only → CellularUnavailableException
```

A JVM cannot pin a socket to the modem, so the SAS call still leaves over the
default route; give `SessionTupleClient` a `Connector` that binds to the modem
when the host routes by source address.

## Build / test


```bash
JAVA_HOME=$HOME/.local/share/mise/installs/java/zulu-25 mvn clean test
```

`src/stubs/java/android/net/` holds **compile-only** signature stubs of the three
framework classes `requestNetwork()` needs (`NetworkCallback` must be subclassed, and
reflection cannot do that without `android.jar`). The jar excludes `android/**`, and
on a device the framework classes are used. Do not add a method to a stub that the
framework does not have.

## Notes

- **minSdk 24** — `HttpURLConnection` + UTF-8 string APIs used here are all
  available on API 24; the artifact compiles with `-release 8`.
- **Call off the main thread** always.
- **Run `authorize()` outside the Activity's lifecycle** (a ViewModel, or an application-scoped
  executor) and deliver the result to whatever screen is current. Bringing the mobile network
  up changes the device configuration (`mcc`/`mnc`): Android can destroy and recreate the
  Activity in the middle of a login. An Activity-bound login is then either started twice or
  its result is dropped. The demo app hit both (seen on the emulator, 2026-12-09) until it
  declared `android:configChanges="mcc|mnc|…"` and started the automatic login only on first
  creation.
- Send `X-Api-Key` when SAS enforces keys; an enforced endpoint rejects with
  `401 UNAUTHENTICATED`.
- Privacy: the SDK never reads subscriber identifiers; pass `msisdn` only if
  your app owns it, and keep it off any UI per project privacy rule.


## Desktop → phone QR hand-off (CAMARA NV v2)

A desktop login has no SIM, so the IP-match path cannot help the person sitting
at it. The bank renders a QR code; the phone scans it and claims the session.

```java
// OFF the main thread — blocking I/O. There is deliberately no executor here:
// the hosting app owns its threading.
QrSessionClient qr = new QrSessionClient();
String sessionId = QrSessionClient.parsePayload(scanned);   // refuses anything not a UUID

QrSessionClient.ClaimResult verdict = qr.claim(
        "https://sas.example.et",
        sessionId,
        cellularBearer,                // binds the socket to the cellular Network
        CellularRequirement.CELLULAR,  // fails closed before the round trip
        null,                          // msisdn, discovery variant
        null,                          // operatorToken, Wi-Fi variant
        apiKeyNullable);

if (!verdict.approved()) {
    // fallbackReason is set — fall back to OTP / passkey / push
}
```

The bearer is the point: `Network.openConnection(URL)` pins **only** the returned
connection to the cellular network, which is what makes the source IP
attestable. A browser and a desktop cannot do this at all — that asymmetry is why
the hand-off exists. A phone on Wi-Fi either carries a TS.43 temporary token or
must fall back to OTP.

Design and verification: `docs/design/camara-qr-handoff.md`.

### Before the claim: "was this you?" (2026-12-10)

A QR code can be relayed: an attacker opens the session on their own desktop
and gets the victim to scan it (RFC 10027 §4). Two checks close most of that
gap, and both need the app:

```java
// 1) Read where and when the sign-in started. No API key: the id is enough.
QrSessionClient.Initiation started;
try {
    started = qr.initiation("https://sas.example.et", sessionId, Connector.DEFAULT);
} catch (QrSessionClient.NoSuchSessionException gone) {
    return showExpired();          // unknown, expired or already claimed: do not claim
}                                  // any other IOException: do not claim either

// 2) Ask the user, as plain text (never as HTML):
//    "Sign-in to <your service> on <started.initiatorDevice>
//     near <started.initiatorLocation> at <started.createdAt> — was this you?"
//    "No" means: do not claim. Offer "report this" instead.
if (!userConfirmed) return;

// 3) When the desktop shows a two-digit code, the user types it here.
String typed = started.bindingCodeRequired ? askForTheTwoDigits() : null;
QrSessionClient.ClaimResult verdict = qr.claim("https://sas.example.et", sessionId,
        cellularBearer, CellularRequirement.CELLULAR, null, null, apiKeyNullable, typed);
```

- `initiation` reads only a 200 answer about this very session, as strict JSON
  (no member twice); `createdAt` must be RFC 3339, `expiresInSeconds` a whole
  number, `bindingCodeRequired` a boolean; `initiatorDevice` /
  `initiatorLocation` are null or 1-64 characters with no control,
  line-separator or bidirectional-override character and no `<` `>`. A 404 is
  `NoSuchSessionException`; every other answer is an `IOException`, never a
  default. Leave out the device or the location from the sentence when it is null.
- The binding code is **typed by the user** from the desktop screen. Never read
  it from the QR (it is not there) or from anywhere else: a code the app fills
  in proves nothing. `claim` refuses anything but exactly two ASCII digits
  before sending. A wrong or missing code consumes the session on the server;
  the verdict is `devicePhoneNumberVerified: false`, reason
  `BINDING_CODE_MISMATCH` — start a new sign-in.

### Transport rules of `QrSessionClient` and `SessionTupleClient` (2026-12-10)

- The base URL must be `https://`. Plain `http://` only with the lab switch:
  `new QrSessionClient(3000, 5000, true)` / `new SessionTupleClient(3000, 3000, true)`
  (`allowInsecureHttp`, lab only, never in a release build). A base URL with a
  query, a fragment or userinfo is refused in every mode. The refusal is an
  `IOException` before any connection is opened.
- Redirects are never followed (`setInstanceFollowRedirects(false)`): a 3xx
  answer is an `IOException`, never a verdict or a status. The tenant key, the
  number and an operator token never reach a `Location`.

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, private builds, **a permissive (Apache-2.0/MIT) SDK option** for apps that cannot carry AGPL, L1/L2 SLA and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
