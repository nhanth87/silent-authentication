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

## Build a bank login app, step by step

This guide builds the login page of a bank web site with this package. On a **phone browser** it
tries the silent login (Number Verification, then SIM Swap at the bank). On a **computer**, which has
no SIM, it uses the QR sign-in: the bank's mobile app on the user's phone confirms. Plain HTML and
ES modules, no framework. The scripts were syntax-checked and their imports checked against this
package. They have not run in a browser yet (see the audit). The backend calls were run end to end
against the packaged Restlink servers.

```
 phone browser:  login page ─► bank /api/login/start ─► navigate to /authorize (prompt=none)
                  operator sees its own mobile address ─► 302 to the bank's redirect_uri
                  callback page ─► bank /api/login/complete ─► /verify + /sim-swap ─► loginSuccess
 computer:       login page ─► bank /api/login/qr/start ─► QR + two digits on screen
                  phone app scans, user confirms + types the digits, claims over mobile data
                  login page polls bank /api/login/qr/status ─► loginSuccess
```

A page **cannot** pin its traffic to the radio and cannot see the route it took. The silent login
works only when the browser really uses mobile data. On Wi-Fi the operator answers `access_denied`
and the page falls back. That is why a computer always uses QR.

### Step 0: what you need

| | |
|---|---|
| Bank backend | the five endpoints of the [reference login backend](../bank-backend/README.md#reference-login-backend-used-by-the-android-ios-and-web-guides), on the same site as the pages (or with CORS for them) |
| Gateway values | the operator's Restlink `issuer`; the registered `redirect_uri` is the callback page, e.g. `https://bank.example.et/cb` |
| Package | `@restlink/ue-sdk-web` 0.4.0 (ES2020, no dependencies), served to the page by your bundler |
| QR renderer | any library that draws a string as a QR code (the example uses `qrcode`) |
| Phone app | the bank's Android or iOS app with the QR confirmation ([Android](../ue-android/README.md#step-5-when-it-fails-and-the-qr-sign-in-of-a-computer), [iOS](../ue-ios/README.md#step-5-when-it-fails-and-the-qr-sign-in-of-a-computer)) |

### Step 1: design the login page

One number field, the **primary button** for the silent login, a secondary button for the QR
sign-in, and a QR panel that shows the code and the two digits big enough to read from a phone.
`login.html`:

```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in — Bank</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 420px; margin: 48px auto; padding: 0 24px; }
    input { width: 100%; padding: 14px; font-size: 18px; box-sizing: border-box; }
    .primary { width: 100%; min-height: 52px; margin-top: 16px; border: 0; border-radius: 8px;
               background: #078930; color: #fff; font-size: 17px; cursor: pointer; }
    .primary:disabled { opacity: .5; cursor: default; }
    .hint { font-size: 13px; color: #555; text-align: center; }
    .secondary { width: 100%; min-height: 44px; margin-top: 12px; }
    #qr { text-align: center; margin-top: 24px; }
    #binding { font-size: 44px; letter-spacing: 12px; font-weight: 700; }
    [hidden] { display: none !important; }
  </style>
</head>
<body>
  <h1>Sign in</h1>
  <label for="phone">Mobile number</label>
  <input id="phone" type="tel" autocomplete="tel" placeholder="+251911111111" value="+2519">

  <button id="silent" class="primary">Sign in with my mobile number</button>
  <p class="hint">On a phone: uses your mobile data for a moment. No SMS code needed.</p>
  <button id="qr-button" class="secondary">On a computer? Sign in with your phone (QR)</button>

  <p id="message" role="status"></p>
  <button id="otp" class="secondary" hidden>Send me a one-time code</button>

  <section id="qr" hidden>
    <canvas id="qr-canvas" width="240" height="240" aria-label="QR code"></canvas>
    <p>Open the bank app on your phone, tap <b>Scan its QR code</b>, and type this code:</p>
    <p id="binding"></p>
    <p class="hint" id="qr-expiry"></p>
  </section>

  <script type="module" src="login.js"></script>
</body>
</html>
```

### Step 2: connect the page to the SDK

| Product | SDK call | Where |
|---|---|---|
| Number Verification (network-based, v1) | `startAuthorization(authorizeUrl)` (navigates this window, silently) | `login.js` |
| | `parseAuthorizationCallback(url, state, {expectedIssuer, redirectUri})`, `clearCallbackFromHistory()` | `callback.js` |
| SIM Swap | **none in the page**: the bank backend asks with a 2-legged token | backend `simSwapCheck` |
| Computer sign-in (QR) | none in the page: the bank backend opens the session, the phone app claims it | `/api/login/qr/*` |
| SIM-based (v2) | Digital Credentials API (`requestSimCredential`), OS sheet, SD-JWT to the backend | [SIM-based through the Digital Credentials API](#sim-based-through-the-digital-credentials-api-digital-credential) |

`startAuthorization` checks the URL the backend built (https, PKCE S256, `prompt=none`, `state`) and
refuses to leave when the browser says it is on Wi-Fi or ethernet (`CellularUnavailableError`).
`login.js`:

```js
import { startAuthorization } from '@restlink/ue-sdk-web/number-verification';
import { CellularUnavailableError } from '@restlink/ue-sdk-web';
import QRCode from 'qrcode';   // any QR renderer; this one draws on a canvas

const BANK = 'https://api.bank.example.et';   // the bank backend (same site, or CORS-enabled)
const $ = (id) => document.getElementById(id);
const phone = () => $('phone').value.trim();
const validPhone = () => /^\+[1-9][0-9]{7,14}$/.test(phone());

async function post(path, body) {
  const r = await fetch(BANK + path, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`bank backend answered ${r.status}`);
  return r.json();
}

function say(text, { otp = false } = {}) {
  $('message').textContent = text;          // textContent: never HTML
  $('otp').hidden = !otp;
}

// Step 2: the button → bank start → SDK navigation (silent, prompt=none).
$('silent').addEventListener('click', async () => {
  if (!validPhone()) return say('Enter your number as +251…');
  $('silent').disabled = true;
  say('Checking your mobile line…');
  try {
    const { loginId, authorizeUrl, state } = await post('/api/login/start', { phone: phone() });
    // The callback page needs both to finish the login; nothing else is kept.
    sessionStorage.setItem('login', JSON.stringify({ loginId, state }));
    startAuthorization(authorizeUrl);       // leaves this page; the answer comes to callback.html
  } catch (e) {
    $('silent').disabled = false;
    if (e instanceof CellularUnavailableError) {
      say('This browser is not on mobile data. Sign in with your phone (QR) or with a code.', { otp: true });
    } else {
      say('Silent sign-in is unavailable right now.', { otp: true });
    }
  }
});

// Step 5: a computer has no SIM. The bank opens a QR session; the phone app confirms it.
$('qr-button').addEventListener('click', () => qrLogin());

async function qrLogin() {
  if (!validPhone()) return say('Enter your number as +251…');
  say('');
  try {
    const { qrId, qrPayload, bindingCode, expiresInSeconds } =
        await post('/api/login/qr/start', { phone: phone() });
    await QRCode.toCanvas($('qr-canvas'), qrPayload, { width: 240 });   // only the opaque id is inside
    $('binding').textContent = bindingCode;                             // shown, never inside the QR
    $('qr').hidden = false;
    const deadline = performance.now() + expiresInSeconds * 1000;
    while (performance.now() < deadline) {
      $('qr-expiry').textContent = `Expires in ${Math.ceil((deadline - performance.now()) / 1000)} s`;
      const a = await post('/api/login/qr/status', { qrId });
      if (!a.pending) return finish(a);                                 // Step 4: true or false
      await new Promise((r) => setTimeout(r, 2000));
    }
    finish({ loginSuccess: false, reason: 'QR_EXPIRED', next: 'OTP' });
  } catch {
    say('QR sign-in is unavailable right now.', { otp: true });
  }
}

// Step 4: the bank's answer. Only loginSuccess === true signs the user in.
export function finish(a) {
  $('qr').hidden = true;
  if (a.loginSuccess === true) {
    location.replace('/home');              // the bank set its session cookie on the answer
    return;
  }
  say(a.reason === 'SIM_SWAPPED'
      ? 'Your SIM card changed recently. Confirm with a one-time code.'
      : 'We could not confirm your mobile number.', { otp: true });
}

if (new URLSearchParams(location.search).get('qr') === '1') qrLogin();   // from callback.html
```

### Step 3: the callback page and the bank backend

The operator sends the browser back to the registered `redirect_uri` with `code`, `state` and `iss`.
That page is `callback.html`. It checks the answer with the SDK, removes the code from the address
bar and the history, and posts it to the bank. The bank runs `nv.complete(code, state)`, then
`nv.verify(token, phone)` (Number Verification, **true** when the line is the number typed), then
`nv.simSwapCheck(t, phone, 240)` (SIM Swap, **true** when the SIM changed in the last 240 hours), and
answers `loginSuccess = verified && !swapped`
([decision table](../bank-backend/README.md#how-the-bank-decides-true-or-false)).

```html
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Signing in…</title></head>
<body>
  <p id="message" role="status">Signing in…</p>
  <p id="fallback" hidden>
    <a href="/login?qr=1">Sign in with your phone (QR)</a> · <a href="/otp">Send me a one-time code</a>
  </p>
  <script type="module" src="callback.js"></script>
</body>
</html>
```

`callback.js`:

```js
import {
  parseAuthorizationCallback, clearCallbackFromHistory, AuthorizationError,
} from '@restlink/ue-sdk-web/number-verification';

const BANK = 'https://api.bank.example.et';
const $ = (id) => document.getElementById(id);

async function post(path, body) {
  const r = await fetch(BANK + path, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`bank backend answered ${r.status}`);
  return r.json();
}

function fallBack(text) {
  $('message').textContent = text;
  $('fallback').hidden = false;
}

// Step 3: this page IS the redirect_uri. The operator sent the browser here with code + state.
async function main() {
  const saved = JSON.parse(sessionStorage.getItem('login') || 'null');
  sessionStorage.removeItem('login');
  if (!saved) return fallBack('This sign-in has expired.');
  let code;
  try {
    ({ code } = parseAuthorizationCallback(location.href, saved.state, {
      expectedIssuer: 'https://sas.example.et',           // the gateway's discovery "issuer"
      redirectUri: 'https://bank.example.et/cb',          // the registered redirect_uri
    }));
  } catch (e) {
    clearCallbackFromHistory();
    const error = e instanceof AuthorizationError ? e.error : 'invalid_response';
    await post('/api/login/failed', { loginId: saved.loginId, error }).catch(() => {});
    return fallBack(error === 'access_denied'
        ? 'We could not confirm your mobile line (are you on Wi-Fi?).'
        : 'We could not confirm your mobile line.');
  }
  clearCallbackFromHistory();                              // the code leaves the address bar and history
  try {
    // The bank redeems the code, calls /verify and SIM Swap, and answers true or false.
    const a = await post('/api/login/complete', { loginId: saved.loginId, code, state: saved.state });
    if (a.loginSuccess === true) return location.replace('/home');   // Step 4: true
    fallBack(a.reason === 'SIM_SWAPPED'                               // Step 4: false
        ? 'Your SIM card changed recently. Confirm with a one-time code.'
        : 'We could not confirm your mobile number.');
  } catch {
    fallBack('Silent sign-in is unavailable right now.');
  }
}

main();
```

### Step 4: the bank answers true or false, the page acts on it

| Backend answer | Page does |
|---|---|
| `{"loginSuccess":true,…}` | go to `/home` |
| `{"loginSuccess":false,"reason":"SIM_SWAPPED","next":"OTP"}` | "Your SIM card changed recently…" + OTP |
| `{"loginSuccess":false,…}` | "We could not confirm your mobile number." + QR / OTP |
| HTTP error / timeout | treat as false |

For a browser the bank should not hand the session to JavaScript. Set it as an `HttpOnly`, `Secure`,
`SameSite=Lax` cookie on the `/api/login/complete` and `/api/login/qr/status` answers that carry
`loginSuccess: true`, and leave `session` out of the JSON. The reference backend returns it in the
JSON, which suits the mobile apps; change that one line for the web.

### Step 5: when it fails: QR on a computer, OTP otherwise

| Where it failed | What the user sees next |
|---|---|
| `CellularUnavailableError` before leaving the page (Wi-Fi / ethernet reported) | QR (on a computer) or OTP |
| callback with `access_denied` (the operator did not see its own address) | links to QR and OTP |
| `invalid_state`, `invalid_issuer`, `invalid_response` | same; log it |
| bank `loginSuccess: false` | OTP (and QR on a computer) |

**The QR sign-in, end to end:**

1. The page posts `/api/login/qr/start {phone}`. The bank gets a single-use NV token for that number
   (CIBA `tel:` hint) and opens the hand-off. It describes the computer from the request's own
   `User-Agent` ("Chrome on Windows"), which the phone will show; the page does not supply it.
2. The page draws `qrPayload` (`silentauth://qr-session/<id>`, nothing else inside) and shows
   `bindingCode` in large digits next to it. The code is never in the QR.
3. On the phone, the bank app scans and shows "Someone is signing in on Chrome on Windows … is it
   you?". The user types the two digits and confirms. The app claims over mobile data, and the
   operator checks that the phone's line is the number.
4. The page polls `/api/login/qr/status` every 2 s until `pending` is gone, or the code expires
   (120 s). The bank turns the result into `loginSuccess` true or false, after its SIM Swap check.
5. A wrong code, a "No" on the phone or an expired code ends in `loginSuccess: false`: show a new QR
   or OTP.

A bank whose backend is in Node can open and poll the hand-off with `QrSessionClient` from
`@restlink/ue-sdk-web/server` instead of the HTTP calls of the Java reference (see
[Desktop half of the QR hand-off](#desktop-half-of-the-qr-hand-off-camara-nv-v2) below).

### Step 6: test it

1. Lab: run the reference backend against the packaged Restlink servers (`docs/BUILD.md`); serve the
   two pages from the bank's origin.
2. Phone browser (Chrome on Android, Safari on iPhone) on mobile data → signed in. On Wi-Fi →
   `access_denied` → QR/OTP links.
3. Computer: "Sign in with your phone (QR)" → scan with the bank app → type the digits → the page
   moves to `/home` by itself. Wait 120 s instead → expired.
4. Production values: the real `issuer` and `redirect_uri`, TLS everywhere (`allowInsecureHttp`
   stays off), the session as an HttpOnly cookie.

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
