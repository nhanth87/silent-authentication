# Silent Auth UE SDK (Web)

`@restlink/ue-sdk-web` — **CAMARA Number Verification v2** in the browser (silent
`prompt=none` authorization, callback parsing, SIM credential via the Digital
Credentials API), the desktop half of the QR hand-off, and the browser-side poster
for the Silent Auth SAS `POST /session-tuple` endpoint. Zero dependencies, ES2020, no
build step, `fetch` + `AbortController` (3000 ms). No authentication logic — approval
happens server-side.

Audit of this package (defects fixed, what was not changed, what needs a real
browser): [`../../docs/design/web-sdk-audit-2026-12.md`](../../docs/design/web-sdk-audit-2026-12.md).
Nothing here has been run in a browser yet; the tests run on Node against fakes and
local HTTP servers.

| Import | What it is |
|---|---|
| `@restlink/ue-sdk-web/number-verification` | authorization request check, silent navigation, callback, Digital Credentials call |
| `@restlink/ue-sdk-web/digital-credential` | the two documents of the SIM-based path: the request for the OS, the token in its answer |
| `@restlink/ue-sdk-web/qr-session` | desktop half of the QR hand-off (open, status, poll) |
| `@restlink/ue-sdk-web/hand-off` | QR on a desktop, link on a phone, App Clip banner tag |
| `@restlink/ue-sdk-web` | session-tuple poster (pre-v2) and the bearer label |

## Usage guide: Number Verification and SIM Swap, network-based (v1) and SIM-based (v2)

Two parties take part in every flow. This package runs in the browser (and its `./server` entry on the bank's server). The bank's server runs
[`../bank-backend`](../bank-backend/README.md) and makes every CAMARA call. The verdict is the
answer the **backend** gets from the operator. The app never sees a phone number, an IMSI, a token
or a verdict it could be fooled into trusting.

| | Number Verification v2 (`/verify`, `/device-phone-number`) | SIM Swap v2 (`/check`, `/retrieve-date`) |
|---|---|---|
| **v1 network-based**: the operator recognises the line from the mobile-data connection | page: `startAuthorization()` (a navigation; works only when the browser is on mobile data) + `parseAuthorizationCallback()`; backend: `start` → `complete` → `verify` | backend only: `clientCredentials` → `simSwapCheck(token, number, maxAge)` |
| **v2 SIM-based**: the SIM proves the line (GSMA TS.43), works on Wi-Fi | page: `requestSimCredential()` (W3C Digital Credentials API, OS sheet) → SD-JWT to the backend → Aggregator; backend: `ciba` / `jwtBearer` with `operatortoken:` (or the Aggregator) → `verify` | same as v1: SIM Swap needs no device step |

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

```js
// page: nothing to configure; the backend sends the authorization URL and its state
import { startAuthorization, parseAuthorizationCallback, clearCallbackFromHistory }
  from '@restlink/ue-sdk-web/number-verification';
```

### v1: Number Verification (network-based, silent)

```js
// 1. backend: var started = nv.start(userSessionId, null);  → authorizeUrl + state to the page
// 2. login page: navigates this window, silently (prompt=none)
try {
  startAuthorization(authorizeUrlFromBackend, { bearerPolicy: 'require-cellular' });
} catch (e) {
  fallBack(e);            // CellularUnavailableError: the browser reports Wi-Fi/ethernet
}
// 3. redirect_uri page
try {
  const { code } = parseAuthorizationCallback(location.href, stateFromBackend, {
    expectedIssuer: 'https://sas.example.et',             // the gateway's discovery "issuer"
    redirectUri: 'https://bank.example.et/cb',
  });
  clearCallbackFromHistory();                             // code leaves the address bar and history
  await sendToBackend(code);
} catch (e) {
  clearCallbackFromHistory();
  fallBack(e);            // AuthorizationError: e.error is a code (access_denied, invalid_state, …)
}
// 4. backend: var done = nv.complete(code, state); boolean ok = nv.verify(done.token(), claimedE164);
```

A page **cannot pin its traffic to the radio**. The silent login works only when the browser's
route is mobile data, so the operator recognises its own address. On Wi-Fi the operator answers
`access_denied`, and you fall back. `bearerPolicy: 'require-cellular'` also refuses when the
browser cannot tell the bearer (Safari, Firefox, every desktop). Without it, those browsers try
and the operator decides. On a desktop, use the QR login below.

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

The browser route is the W3C **Digital Credentials API**. It needs a user gesture and shows an OS
sheet, so it is SIM-based but **not silent**. The SD-JWT it returns is opaque: it goes to the
backend, which gives it to the Aggregator, and the Aggregator presents the operator token to the
operator.

```js
import { requestSimCredential } from '@restlink/ue-sdk-web/number-verification';
import { digitalCredentialRequest, simCredentialToken } from '@restlink/ue-sdk-web/digital-credential';

const dc = digitalCredentialRequest(aggregatorAnswerFromBackend, { nonce });
if (!dc.eligible) return fallBack(dc.fallbackOptions);     // the user saw nothing
button.onclick = async () => {                              // must be a user gesture
  try {
    const credential = await requestSimCredential({ requests: dc.requests });
    await sendToBackend(simCredentialToken(credential, dc.aggregatorId));   // never parse or log it
  } catch (e) { fallBack(e); }
};
```

Limits: Chrome 141+ and Safari 26+ only (not Firefox, not in-app web views). The page has never
been run against a real browser. The CAMARA guide (`dc_api`) and the W3C draft (`dc_api.jwt`)
disagree on the response mode; see
[SIM-based through the Digital Credentials API](#sim-based-through-the-digital-credentials-api-digital-credential).
When the operator hands a bare TS.43 temporary token to your backend instead, the backend presents
it itself:

```java
AccessToken t = nv.jwtBearer("operatortoken:" + temporaryToken, NumberVerificationBackend.SCOPE_VERIFY);
boolean ok = nv.verify(t, claimedE164);
```

The `operatorToken` option of `startAuthorization` (the token in the URL) is **deprecated**, and
the production gateway refuses it (`operator_token_not_accepted`).

### v2: SIM Swap

There is nothing SIM-based to add. After a v2 verification, the backend runs the
[v1 SIM Swap](#v1-sim-swap) call with the verified number. The temporary token is single use and
has already been spent on `/verify`.

### When it fails

| What you get | Meaning | Next step |
|---|---|---|
| `CellularUnavailableError` | the browser reports Wi-Fi/ethernet (or unknown, with `require-cellular`) | v2 if available, QR from a desktop, else OTP / passkey |
| `AuthorizationError` `access_denied` / `login_required` | the operator did not recognise the line | v2 or OTP. Do not retry the same way |
| `AuthorizationError` `invalid_state` / `invalid_issuer` / `invalid_response` | the callback is not this request's answer | OTP; report it |
| `operator_token_not_accepted` | the deprecated token-in-URL path is closed | present the token from the backend |
| `DigitalCredentialError`, `NotAllowedError`, `AbortError` | no SIM credential (declined, unsupported, not eligible) | OTP |
| backend `verify` = `false` | the line is not the claimed number | OTP. Not proof of fraud on its own |
| backend `simSwapCheck` = `true` | the SIM changed recently | step-up or refuse high-value actions |

### Desktop login by QR (the browser opens, the phone confirms)

A desktop has no SIM. The bank's **server** opens a QR session with `QrSessionClient` (import it
from `@restlink/ue-sdk-web/server`), passes what it sees of the desktop (`initiator: { device,
location }`), and shows the QR code plus the two-digit `bindingCode`. The phone app (Android or iOS
SDK) asks the user "was this you?", and the user types the code. The server polls the verdict. See
[Desktop half of the QR hand-off](#desktop-half-of-the-qr-hand-off-camara-nv-v2) below. In
production the binding code is mandatory.

## CAMARA Number Verification v2 (reference)

Design and evidence:
[`../../docs/design/camara-nv2-device-sdk.md`](../../docs/design/camara-nv2-device-sdk.md).

```js
import {
  startAuthorization, parseAuthorizationCallback, clearCallbackFromHistory,
} from '@restlink/ue-sdk-web/number-verification';

// 1. Login page: the backend built the URL (prompt=none, PKCE S256, state, nonce).
try {
  startAuthorization(authorizeUrlFromBackend, { operatorToken });   // navigates this window
} catch (e) {
  // CellularUnavailableError: the page reports Wi-Fi/ethernet and has no token → OTP / QR
}

// 2. redirect_uri page: hand the code to the backend, which redeems it and calls /verify.
try {
  const { code } = parseAuthorizationCallback(location.href, stateFromBackend, {
    expectedIssuer: 'https://sas.example.et',        // optional, see "Issuer" below
  });
  clearCallbackFromHistory();                        // the code leaves the address bar and the history entry
  await sendToBackend(code);
} catch (e) {
  // AuthorizationError: e.error is a code (access_denied, invalid_state, …) → OTP / passkey
}
```

What a page can and cannot do:

- It **cannot pin traffic to the radio**, and it cannot see which route a request took.
  `navigator.connection` is an observation the page makes about its own device; see
  "Over the mobile network" below for exactly what it is worth. The SDK refuses to
  navigate when the browser positively reports Wi-Fi or ethernet. An unknown bearer
  (Safari, Firefox, every desktop browser) is allowed by default, because the operator
  fails closed with `error=access_denied` when the address is not its own.
  `bearerPolicy: 'require-cellular'` refuses unknown too.
- It **can** run the authorization request silently as a navigation of the window the
  SDK runs in, with `prompt=none`. The request is validated first: https,
  `response_type=code`, PKCE `S256`, `prompt=none`, `state`, `scope`, `client_id`, an
  https `redirect_uri`, no repeated parameter, well-formed percent-encoding. A refusal
  names the rule and never echoes the URL.
- It **cannot** read a SIM token: `navigator.getSimToken()` does not exist. The OS route
  that does exist is the W3C **Digital Credentials API** (next section). It needs a user
  gesture and shows an OS sheet: it is SIM-based but not silent.
- On a desktop (no SIM) use the QR hand-off below.

**The callback.** `parseAuthorizationCallback` refuses a repeated parameter, an OAuth
`error`, a missing code, and a `state` that is not the expected one; a blank expected
state never matches. `error.error` is always a short code: text in the `error` parameter
that is not a code is reported as `invalid_response`. The callback URL can be typed by
anyone, so `error.description` (the `error_description` parameter) is cut to 256
printable characters and is a non-enumerable property: `JSON.stringify(error)`,
`console.log(error)` and loggers do not print it. If you show it, use `textContent`.

**Issuer (RFC 9207).** With `expectedIssuer`, the callback must carry an `iss` parameter
equal to it exactly (no URL normalisation), on a success and on an error; a missing or
different issuer is `invalid_issuer` — the same rule as the Android and iOS SDKs. Pass
the `issuer` of the gateway's discovery document; the Restlink gateway sends `iss` on
every redirect and advertises `authorization_response_iss_parameter_supported`.
`requireIssuer` is kept but deprecated: `expectedIssuer` alone now refuses a callback
without `iss`. Without `expectedIssuer`, `iss` is not looked at.

### Hardening of the authorization path (2026-12-10)

- **Request shape.** `parseAuthorizeUrl` (and so `startAuthorization`) refuses userinfo
  (`https://user@host`) and a fragment in the authorization URL and in `redirect_uri`,
  before anything is navigated.
- **Callback address.** `parseAuthorizationCallback(url, state, { redirectUri })`
  compares the callback with the request's `redirect_uri`: same scheme and host (letter
  case ignored), same effective port (`https://bank/cb` and `https://bank:443/cb` are
  the same), same path exactly; otherwise `invalid_response`. Without `redirectUri` the
  address is not compared, as before.
- **State on errors.** An error callback whose `state` is missing or not this request's
  is `invalid_state`, not the server's error: an error for another request says nothing
  about this one.
- **Operator token (deprecated).** `withOperatorToken` and the `operatorToken` option of
  `startAuthorization` are deprecated: the token belongs on the bank backend (CIBA
  `login_hint` or the JWT bearer grant, `sdk/bank-backend`). Behaviour is unchanged,
  except that the token path navigates with `location.replace`, so the URL that carries
  the token is not left as a history entry. Pass the `method` `startAuthorization`
  returned to `parseAuthorizationCallback({ method })`: on the token path an
  `invalid_request` is reported as `operator_token_not_accepted`, the answer of a gateway
  that no longer accepts the device-carried token — fall back.
- **Clearing the callback.** `clearCallbackFromHistory()` removes `code`, `state`,
  `iss`, `error`, `error_description` and `error_uri` from the address bar and the
  current history entry with `history.replaceState` (RFC 9700 §4.3.1), keeping any other
  parameter and the fragment. Call it once the callback is read, whatever the outcome.
  The parser itself stays pure and never touches the page.

**Keep the flow on https.** From Chrome 154 the browser asks the user before navigating
to a public plain-HTTP page, an HTTP step inside a redirect chain included (Chromium
"Ask-before-HTTP" guide), and the authorization response must not travel unencrypted
(RFC 9700 §2.6). `allowInsecureHttp` is for the lab.

Nothing is logged by the SDK. Error messages carry rule names and codes only.

## SIM-based through the Digital Credentials API (`/digital-credential`)

Shapes from the CAMARA NV r4.2 "Operator Token Acquisition" guide (Steps 1.3, 1.4, 2)
and Android's "Implement phone number verification"; the checks are the Android SDK's
(`DigitalCredentialRequest`, `DigitalCredentialResponse`).

```js
import { requestSimCredential } from '@restlink/ue-sdk-web/number-verification';
import {
  digitalCredentialRequest, simCredentialToken,
} from '@restlink/ue-sdk-web/digital-credential';

// The backend asked the Aggregator (POST /openid4vp/credentials) and passes the answer on.
const dc = digitalCredentialRequest(aggregatorAnswer, { nonce });
if (!dc.eligible) {
  return fallBack(dc.fallbackOptions);          // e.g. ['sms_otp', 'totp']; the user saw nothing
}
button.onclick = async () => {                  // must be a user gesture
  try {
    const credential = await requestSimCredential({ requests: dc.requests });
    const sdJwt = simCredentialToken(credential, dc.aggregatorId);
    await sendToBackend(sdJwt);                 // opaque: never parse, store or log it
  } catch (e) {
    fallBack();                                 // DigitalCredentialError, SimCredentialUnsupportedError,
  }                                             // or the browser's NotAllowedError / AbortError / TypeError
};
```

- `digitalCredentialRequest` accepts the Aggregator's credential object, an OpenID4VP
  request the backend built, or a complete `{ requests: [...] }` envelope, as JSON text
  or as an object. It builds
  `{"requests":[{"protocol":"openid4vp-v1-unsigned","data":{…}}]}` and refuses anything
  that is not exactly one of the three. An answer with an `error` member is the
  Aggregator's fallback (`eligible === false`), not an exception.
- `simCredentialToken` returns `data.vp_token[<aggregator id>][0]` exactly as received,
  or throws. An `error` in `data` is a refusal even when a token is present.
- The SD-JWT goes to the **backend**, which sends it to the Aggregator
  (`sub = "vp_token:" + SD-JWT`). It is **not** the `operatorToken` of
  `startAuthorization`: that is a bare TS.43 token for the operator's authorization
  server, which cannot open an SD-JWT.

Three things to know before relying on this path:

1. **Not run in a browser.** The guide's code is for an Android app; for the web it says
   only that the same request goes through `navigator.credentials.get`.
2. **The two specifications disagree on the response mode.** The guide and Android use
   `response_mode: "dc_api"` and read `data.vp_token`. The W3C Digital Credentials draft
   of 4 December 2026 (§6.5, §6.6) tells a browser to refuse an OpenID4VP request whose
   `response_mode` is not `dc_api.jwt`, and to refuse an answer with `vp_token` in the
   clear. A browser that follows the draft will reject the guide's request. Both modes
   pass `digitalCredentialRequest` (`dc.responseMode` says which); with `dc_api.jwt` the
   answer is `data.response`, encrypted for the backend: send `credential.data` to the
   backend whole instead of calling `simCredentialToken`.
3. **Where it exists.** `DigitalCredential` is in Chrome 141+ and Safari 26+, not in
   Firefox and not in Android WebView or iOS in-app web views (MDN browser-compat-data,
   read 2026-12-09). A page cannot read carrier ids, so the eligibility pre-check of the
   guide's Step 1.1 is not available to it.

## "Over the mobile network" from a browser

A web page **cannot** force its traffic onto 4G/5G: there is no interface API in a
browser, and on a phone attached to both Wi-Fi and a mobile network the request leaves
over Wi-Fi. That makes IP-match silent auth unsuitable for most mobile-web logins — the
honest answer is the native SDKs (`ue-sdk-android`, `ue-sdk-ios`).

What this package does is *observe and refuse*, and this is what the observation is
worth (Network Information API, a WICG draft; browser support from MDN
browser-compat-data, read 2026-12-09):

| The page reads | It means | It does not mean |
|---|---|---|
| `connection.type === 'cellular'` | the browser says the device's connection is a mobile one. Reported by Chromium on Android (Chrome, WebView, Opera, Samsung Internet) and on ChromeOS only | that this request leaves on that connection, that the SIM is the operator's, that no VPN or proxy is in the path, or that the claimed number is on this SIM |
| `connection.type === 'wifi'` / `'ethernet'` | the device's connection is not a mobile one: the SDK refuses, nothing is sent | that the user has no mobile data (a laptop behind a phone hotspot reports Wi-Fi) |
| no `connection.type` | Safari, every browser on iOS, Firefox, Chrome and Edge on a desktop: `UNKNOWN` | anything |
| `connection.effectiveType === '4g'` | recently measured round-trip time and throughput were good | LTE. A slow LTE cell reads `3g`, a fast HSPA cell reads `4g`; `NR` is never claimed |

The value is a **declaration by the device**, and any script in the page can replace
`navigator.connection`. The SAS treats it as advisory: `WIFI` / `FIXED` make it refuse,
nothing raises assurance. The label is posted as `accessTech` in the body of
`/session-tuple`; this SDK does not send the `X-Sas-Access-Tech` header the native SDKs
mirror it in.

```js
import { SessionTupleClient } from '@restlink/ue-sdk-web';

const client = new SessionTupleClient({
  baseUrl: sasBaseUrl,
  requireCellular: true,   // default false (lab)
});

try {
  await client.send({ msisdn });
} catch (err) {
  if (err.code === 'CELLULAR_UNAVAILABLE') {
    // Nothing was sent. Take the OTP / passkey path — never "retry anyway".
  }
}
```

With `requireCellular`, anything the API cannot see is `UNKNOWN` and therefore refused —
which is every browser except Chromium on Android and ChromeOS.

## Usage (session tuple, pre-v2)

```js
import { SessionTupleClient } from '@restlink/ue-sdk-web';

const client = new SessionTupleClient({
  baseUrl: 'https://sas.example.et', // https required; http only with allowInsecureHttp (lab)
  onError: (err) => console.warn('tuple failed', err),
});
const { status } = await client.send({ msisdn: '+251911111111' });
if (status !== 200) {
  // non-fatal for login: SAS falls back to OTP/TOTP path
}
```

Request produced:

```
POST /session-tuple
Content-Type: application/json

{"ts":1724200000000,"msisdn":"+251911111111"}
```

A browser cannot observe the real CGNAT IP/port, so the body carries `ts` plus an
optional app-supplied `msisdn`; nulls are omitted. Only the status of the answer is used:
the body is released unread, and a redirect is a transport failure (the request is not
replayed to wherever `Location` points).

## QR on a desktop, a link on the phone (`/hand-off`)

A phone cannot scan its own screen. The same hand-off session is therefore shown
as a QR code on a desktop and as a tappable link on a phone. On iOS the link opens
the bank's App Clip card; on Android it opens the bank app through an App Link.

```js
import { presentHandOff, appClipBannerTag } from '@restlink/ue-sdk-web/hand-off';

const view = presentHandOff({ sessionId, linkBase: 'https://clip.bank.example/s' });
// view.kind === 'qr'   → render view.url as a QR code (desktop)
// view.kind === 'link' → render a button to view.url (iPhone / Android); keep polling status

// Server-side, in the HTML served at https://clip.bank.example/s/<id>:
appClipBannerTag({ appStoreId: '123456789', appClipBundleId: 'et.bank.app.Clip' });
// <meta name="apple-itunes-app" content="app-id=…, app-clip-bundle-id=…, app-clip-display=card">
```

The link is always `https://<the bank's host>/<path>/<session id>`: no other scheme, no
query, no fragment, no credentials, and no quote, angle bracket, backslash or white
space. The banner tag is built from digits and a bundle id only. Both are still values:
escape them like any other value when writing HTML, and set the link with
`element.href = view.url`, not by building markup.

The session id lives in the URL path: Safari's `app-argument` is not passed to App
Clips, and a custom `silentauth://` scheme would not open an App Clip from the
camera. Safari reads the banner tag when the page loads, so render it server-side
rather than inserting it from script.

## Desktop half of the QR hand-off (CAMARA NV v2)

A browser **cannot** claim a session — it has no SIM and cannot bind a socket to
a radio. This module therefore only opens the hand-off and reports the phone's
verdict, which is the whole point of the flow.

**Run it on the bank's server** (Node 18+), or behind an endpoint of the bank that adds
the credentials. `authorization` is an access token and `apiKey` is the tenant's key; a
key written into a page is readable by everyone who loads the page. The gateway also
configures no CORS today, so a page on another origin could not call it anyway.

```js
import { QrSessionClient } from '@restlink/ue-sdk-web/qr-session';

const qr = new QrSessionClient({
  baseUrl: 'https://sas.example.et',
  authorization: nvAccessToken,        // single-use NV bearer for the bank session
  apiKey: process.env.SAS_TENANT_KEY,  // server side only
  phoneNumber: '+251911111111',        // omit for the discovery variant
});

const { sessionId, qrPayload } = await qr.create();   // render qrPayload as a QR image
// ... the customer scans it with their phone ...

const status = await qr.poll(sessionId, { intervalMs: 1500 });
if (status.approved) {
  // only ever true for a JSON `true` on a RESOLVED session, in a 2xx answer about this session
} else {
  // fall back to OTP / passkey / push
}
```

Fail-closed, in detail:

- `approved` needs a 2xx answer that is one flat JSON object of at most 64 KiB, names
  this session (or none), has `state: "RESOLVED"` and `devicePhoneNumberVerified: true`
  as a JSON boolean. `"true"`, `1`, a member named twice, another session's id, a 4xx or
  5xx body, an answer that is too long or too late: all are `state: UNKNOWN`, not
  approved. `status.httpStatus` says what the server answered.
- `devicePhoneNumberVerified` is `null` while pending — distinct from `false`.
- `qrPayload` is always `silentauth://qr-session/<this session's id>`; a server answer
  with any other payload is refused, so the customer's camera is never pointed
  somewhere else.
- `fallbackReason` and `decision` are codes (`SIM_SWAP_SUSPECT`) or `null`: text from
  the server that is not a code does not reach the page.
- `poll` ends on `RESOLVED`, `EXPIRED`, a 4xx other than 408 / 429 (the session is gone
  or the credentials are refused), or the deadline; it resolves with the last status
  rather than throwing, so a timeout cannot become a retry loop that looks like consent.
  A transport failure rejects.
- A redirect is a transport failure: the bearer and the tenant key are not replayed to
  another origin.

Design and verification: `docs/design/camara-qr-handoff.md`.

### Server entry point `./server` (0.4.0, 2026-12-10)

```js
import { QrSessionClient, SessionTupleClient } from '@restlink/ue-sdk-web/server';
```

`./server` re-exports the clients that carry an access token or a tenant key
(`QrSessionClient`, `SessionTupleClient` for its `apiKey` option, `QrState`,
`AccessTech`). Import them from there in the bank's server code, so a page bundle
built from the page entry points cannot pull them in by accident. The old entry
points (`.`, `./qr-session`) export the same classes unchanged, and
`qr-session.d.ts` keeps its type-only `AccessTech` re-export: removing either
would not be additive.

### Telling the user where the sign-in started, and the binding code (2026-12-10)

A QR code can be relayed to a victim (RFC 10027 §4). `create` takes what the bank
sees of the desktop request, and returns the code the desktop must show:

```js
const { sessionId, qrPayload, bindingCode } = await qr.create({
  initiator: { device: 'Chrome on Windows', location: 'Addis Ababa' },  // from the request, not user input
});
// Render qrPayload as the QR image. When bindingCode is not null, show the two
// digits NEXT TO the image ("Type 07 on your phone") — never inside the QR.
```

- The phone reads `initiator` back and asks "was this you?" before it claims
  (RFC 10027 §6.1.16); the user types `bindingCode` on the phone (§6.1.17).
- `device` and `location` are each optional, 1-64 characters, no control
  character, no `<` `>` (also no line separator or bidirectional-formatting
  character); anything else is a `TypeError` before any request.
- `bindingCode` is exactly two digits or `null` (gateway mode `off`); any other
  value refuses the whole answer. `status()` and `poll()` never report a code.

### Cancelling, polling rate and back-off (2026-12-10)

```js
const controller = new AbortController();
const status = await qr.poll(sessionId, { intervalMs: 1500, signal: controller.signal });
// controller.abort() ends the poll at once, also in the middle of a pause.
```

- `status(id, { signal })`, `poll(id, { signal })` and `SessionTupleClient.send({ signal })`
  take an `AbortSignal`; an aborted signal rejects with its reason before anything
  is sent.
- The pause between polls is at least 250 ms (`MIN_POLL_INTERVAL_MS`). After a 429 or
  503 the next pause honours `Retry-After` in seconds (RFC 9110 §10.2.3; RFC 6585 §4
  for 429), or else doubles per busy answer in a row up to 30 s; either is cut at the
  deadline. `status.retryAfterSeconds` carries the value.
- The deadline is measured with `performance.now()` (a monotonic clock), so a wall
  clock set from the network mid-poll does not end or stretch it. `clock` in the
  constructor options is a seam for tests.

### Transport rules (2026-12-10)

`QrSessionClient` and `SessionTupleClient` require an absolute `https:` base URL; plain
`http:` only with `allowInsecureHttp: true` (lab only). A base URL with a query, a
fragment or userinfo is refused in every mode. Both throw a `TypeError` from the
constructor. Redirects stay transport failures (`redirect: 'error'`).

## Types

Every module has a hand-written `.d.ts`. `test/declarations.test.mjs` fails when an
export has no declaration, when a declaration has no export, and when kinds, parameter
counts, optional parameters, class members or the documented `@throws` classes differ.

## Test

```bash
node --test   # or: npm test (Node >= 18) — see docs/BUILD.md for the current count
```

## Security notes

- **HTTPS-only in production** — the SDK does no TLS pinning; plain HTTP is
  lab use only.
- **No credential in a page.** A tenant API key or an access token shipped in page
  script is published. The NV flow needs none in the browser: the backend builds the
  authorization URL and redeems the code.
- A failed/missing tuple is expected on Wi-Fi/no-binding devices; treat as
  "fall back", never retry-storm the endpoint.
- The SDK never returns an MSISDN or an IMSI and never puts one in a message. The
  number the user typed is the page's own input.
- On the callback page: no third-party scripts or links and `Referrer-Policy: no-referrer`
  (RFC 9700 §4.2.4). The code also sits in the browser history (RFC 9700 §4.3.1):
  remove it from the URL once read, as in the example above.

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, private builds, **a permissive (Apache-2.0/MIT) SDK option** for apps that cannot carry AGPL, L1/L2 SLA and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
